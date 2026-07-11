"""
DFIR triage: analyse an HTML file for tracking beacons and smuggling payloads.
Regex-first for speed; anything suspicious gets flagged for manual review.
"""

import re
import base64
import hashlib
from urllib.parse import urlparse, parse_qs

# ---------------------------------------------------------------------------

BEACON_PATTERNS = [
    ("img_src",         r'<img[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']'),
    ("link_href",       r'<link[^>]*\bhref\s*=\s*["\']([^"\']+)["\']'),
    ("script_src",      r'<script[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']'),
    ("iframe_src",      r'<iframe[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']'),
    ("video_src",       r'<video[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']'),
    ("audio_src",       r'<audio[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']'),
    ("source_src",      r'<source[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']'),
    ("css_url",         r'url\s*\(\s*["\']?([^"\')]+)["\']?\s*\)'),
    ("font_face_src",   r'@font-face[^}]*src\s*:\s*url\s*\(\s*["\']?([^"\')]+)["\']?\s*\)'),
    ("import_css",      r'@import\s+["\']([^"\']+)["\']'),
]

JS_BEHAVIOURS = [
    ("fetch",           r'\bfetch\s*\('),
    ("xhr",             r'\bXMLHttpRequest\b'),
    ("send_beacon",     r'\bnavigator\.sendBeacon\b'),
    ("websocket",       r'\bnew\s+WebSocket\b'),
    ("eventsource",     r'\bnew\s+EventSource\b'),
    ("geo_api",         r'navigator\.geolocation'),
    ("webrtc",          r'RTCPeerConnection'),
    ("canvas_fp",       r'toDataURL|getImageData'),
    ("webgl_fp",        r'WEBGL_debug_renderer_info|UNMASKED_(VENDOR|RENDERER)'),
    ("timing_fp",       r'performance\.(now|timing|memory)'),
    ("atob",            r'\batob\s*\('),
    ("blob_url",        r'URL\.createObjectURL\s*\(\s*new\s+Blob'),
    ("anchor_download", r'<a[^>]*\bdownload\b'),
    ("form_autosubmit", r'\.submit\s*\(\s*\)'),
    ("meta_refresh",    r'<meta[^>]*http-equiv=["\']?refresh'),
]

SMUGGLING_INDICATORS = [
    "URL.createObjectURL",
    "new Blob(",
    "atob(",
    "download=",
    "MSBlobBuilder",
    "msSaveBlob",
]

# Known benign / phishing-simulator infrastructure — whitelist for triage
KNOWN_BENIGN = [
    "knowbe4.com", "cofense.com", "hoxhunt.com",
    "canarytokens.org", "canarytokens.com",
    "mailtrack.io", "hubspot.com", "sendgrid.net",
    "google-analytics.com", "googletagmanager.com",
    "doubleclick.net", "facebook.com/tr",
]


def analyse_html(html):
    if not html:
        return None

    sha256 = hashlib.sha256(html.encode("utf-8", errors="replace")).hexdigest()
    size = len(html.encode("utf-8", errors="replace"))
    lines = html.count("\n") + 1

    findings = []
    urls_seen = {}
    for name, pat in BEACON_PATTERNS:
        for m in re.finditer(pat, html, re.IGNORECASE | re.DOTALL):
            u = m.group(1).strip()
            if not u or u.startswith(("data:", "#", "javascript:")):
                continue
            urls_seen.setdefault(u, []).append(name)

    beacons = []
    for u, kinds in urls_seen.items():
        parsed = urlparse(u)
        host = parsed.netloc or "(relative)"
        params = parse_qs(parsed.query)
        # heuristic: presence of a single-value 'unique-looking' param
        unique_params = {k: v for k, v in params.items() if v and len(v[0]) >= 6}
        benign = any(b in host.lower() for b in KNOWN_BENIGN)
        beacons.append({
            "url": u,
            "host": host,
            "path": parsed.path,
            "kinds": list(set(kinds)),
            "params": params,
            "unique_params": unique_params,
            "scheme": parsed.scheme,
            "benign_match": benign,
        })

    behaviours = []
    for name, pat in JS_BEHAVIOURS:
        matches = re.findall(pat, html, re.IGNORECASE)
        if matches:
            behaviours.append({"name": name, "count": len(matches)})

    # Smuggling: look for large base64 blobs
    smuggling_hits = []
    for m in re.finditer(r'["\']([A-Za-z0-9+/=]{200,})["\']', html):
        blob = m.group(1)
        try:
            decoded = base64.b64decode(blob, validate=False)
            magic = decoded[:8].hex()
            smuggling_hits.append({
                "length_b64": len(blob),
                "length_decoded": len(decoded),
                "first_bytes_hex": magic,
                "likely_type": _magic_to_type(decoded[:8]),
                "sha256": hashlib.sha256(decoded).hexdigest(),
                "preview": blob[:60] + "...",
            })
        except Exception:
            pass

    smuggling_signals = [s for s in SMUGGLING_INDICATORS if s in html]

    # Score
    score = 0
    score += sum(3 for b in beacons if not b["benign_match"])
    score += sum(2 for b in beacons if b["unique_params"])
    score += len(behaviours) * 2
    score += len(smuggling_hits) * 8
    score += len(smuggling_signals) * 5
    verdict = _verdict(score, beacons, smuggling_hits)

    return {
        "sha256": sha256,
        "size_bytes": size,
        "lines": lines,
        "beacons": beacons,
        "unique_hosts": sorted({b["host"] for b in beacons}),
        "js_behaviours": behaviours,
        "smuggling_blobs": smuggling_hits,
        "smuggling_signals": smuggling_signals,
        "score": score,
        "verdict": verdict,
    }


def _magic_to_type(head):
    if head.startswith(b"MZ"):
        return "PE executable (.exe/.dll)"
    if head.startswith(b"PK"):
        return "ZIP / Office document"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"%PDF"):
        return "PDF"
    if head.startswith(b"Rar!"):
        return "RAR"
    if head.startswith(b"7z"):
        return "7-Zip"
    if head[:4] == b"CD00" or (len(head) >= 5 and head[1:5] == b"CD00"):
        return "ISO image"
    return "unknown"


def _verdict(score, beacons, smuggling_hits):
    if smuggling_hits:
        return ("CRITICAL", "HTML smuggling payload embedded — treat as active malware.")
    if score >= 15:
        return ("HIGH", "Multiple beacons and fingerprinting behaviour detected.")
    if score >= 6:
        return ("MEDIUM", "Beacon activity present. Verify actor infrastructure.")
    if beacons:
        return ("LOW", "External resources fetched — likely tracking, verify hosts.")
    return ("CLEAN", "No obvious beacon or smuggling indicators.")

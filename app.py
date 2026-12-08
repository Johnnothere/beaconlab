"""
BEACONLAB — Flask app.

Wires the existing generator.py (lure/beacon builder) and triage.py (DFIR
analyser) to a small Token/Hit store (database.py) and the case-file
dashboard templates. See README.md for the full route table and beacon
technique list.

Rebuilt after app.py/database.py were previously overwritten with an
unrelated stub — this restores the token/beacon model that generator.py,
triage.py, and the templates already expect.
"""

import os
import io
import json
import secrets
import datetime
import urllib.request
import urllib.error

from flask import (
    Flask, render_template, request, jsonify, redirect,
    url_for, send_file, abort, Response, g
)

import generator
import triage
from database import db, Token, Hit

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

APP_ENV = os.environ.get("APP_ENV", "dev")
PUBLIC_URL = os.environ.get("PUBLIC_URL", "http://localhost:5000").rstrip("/")
SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-change-me")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "").strip()
GEO_PROVIDER = os.environ.get("GEO_PROVIDER", "ip-api").strip().lower()
DB_PATH = os.environ.get("DB_PATH", "beaconlab.db")

GATED_PREFIXES = ("/generate", "/case/", "/triage", "/api/", "/download/")

BOT_UA_MARKERS = (
    "bot", "crawler", "spider", "headless", "python-requests", "curl/",
    "wget/", "facebookexternalhit", "slackbot", "monitoring", "pingdom",
    "uptime", "go-http-client", "libwww-perl", "scrapy",
)

# Passive-asset beacons served by GET; the JS that requests them appends a
# stray "&r=<random>" with no leading "?" (a quirk of generator.py's URL
# assembly), so the request path arrives as e.g. "px.gif&r=0.123" rather
# than "px.gif?r=0.123". We match by prefix rather than exact path so those
# still register as hits instead of 404ing.
PASSIVE_KINDS = [
    ("px.gif", "img_pixel", "image/gif"),
    ("bg.gif", "css_bg", "image/gif"),
    ("iframe.gif", "iframe", "image/gif"),
    ("style.css", "css", "text/css"),
    ("font.woff2", "font", "font/woff2"),
    ("preload.js", "prefetch", "application/javascript"),
]

ACTIVE_KINDS = {
    "screen": "screen_res",
    "locale": "locale",
    "fp": "js_fingerprint",       # also reused by the sendbeacon unload ping (see below)
    "behavior": "behavioral",
    "webrtc": "webrtc_leak",
    "ports": "port_scan",
    "geo": "geo_watch",
    "xhr": "async_xhr",
}

# 1x1 transparent GIF
_PIXEL_GIF = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c00000000"
    "010001000002024401003b"
)

# ---------------------------------------------------------------------------
# App / DB setup
# ---------------------------------------------------------------------------

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_PATH}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db.init_app(app)

with app.app_context():
    db.create_all()

_geo_cache = {}


# ---------------------------------------------------------------------------
# Admin gate
# ---------------------------------------------------------------------------

@app.before_request
def _admin_gate():
    # Always allow CORS preflight through — no auth check on OPTIONS
    if request.method == "OPTIONS":
        return
    if not ADMIN_TOKEN:
        return
    if request.path == "/health" or request.path.startswith("/b/"):
        return
    if not request.path.startswith(GATED_PREFIXES):
        return
    supplied = request.args.get("t") or request.headers.get("X-Admin-Token", "")
    if not secrets.compare_digest(supplied, ADMIN_TOKEN):
        abort(401, description="Missing or invalid admin token.")


@app.after_request
def _cors(response):
    """
    Beacon endpoints must be reachable from file:// and any origin — the whole
    point is that a downloaded lure HTML can call back home.  Add CORS headers
    to every /b/ response (including the OPTIONS preflight reply).
    """
    if request.path.startswith("/b/"):
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Max-Age"] = "86400"
    return response


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _log_hit(token_id, hit_type, cid=None, extra=None):
    hit = Hit(
        token_id=token_id,
        hit_type=hit_type,
        cid=cid,
        ip=_client_ip(),
        user_agent=request.headers.get("User-Agent", ""),
        referer=request.headers.get("Referer", ""),
        extra=json.dumps(extra or {}),
    )
    db.session.add(hit)
    db.session.commit()
    return hit


def _is_bot(user_agent):
    ua = (user_agent or "").lower()
    return any(marker in ua for marker in BOT_UA_MARKERS)


def _geo_lookup(ip):
    if not ip or ip in ("unknown", "127.0.0.1", "::1") or ip.startswith(("10.", "192.168.", "172.16.")):
        return {}
    if ip in _geo_cache:
        return _geo_cache[ip]
    if GEO_PROVIDER == "none":
        return {}
    geo = {}
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,city,country,lat,lon,isp,as"
        with urllib.request.urlopen(url, timeout=2.5) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        if data.get("status") == "success":
            geo = {
                "city": data.get("city"),
                "country": data.get("country"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "isp": data.get("isp"),
                "asn": data.get("as"),
            }
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        geo = {}
    _geo_cache[ip] = geo
    return geo


def _group_hits_into_sessions(hits):
    """
    Reconstruct 'sessions' (one page-open, one target) from a flat Hit list.
    Hits carrying a cid (all active JS beacons) are grouped by that id.
    Hits without a cid (passive asset loads, which generator.py's JS never
    tags with a session id) are stitched to the most recent session from the
    same IP + user-agent within a 90s window, or start a new one.
    """
    sessions = {}
    order = []
    window = datetime.timedelta(seconds=90)

    def _parse_ts(ts):
        try:
            return datetime.datetime.fromisoformat(ts)
        except (ValueError, TypeError):
            return datetime.datetime.utcnow()

    fallback_key_last = {}  # (ip, ua) -> (session_key, last_dt)

    for h in hits:
        dt = _parse_ts(h.ts)
        if h.cid:
            key = f"cid:{h.cid}"
        else:
            fk = (h.ip, h.user_agent)
            prev = fallback_key_last.get(fk)
            if prev and (dt - prev[1]) <= window:
                key = prev[0]
            else:
                key = f"anon:{h.id}"
            fallback_key_last[fk] = (key, dt)

        if key not in sessions:
            sessions[key] = {
                "ts_first": h.ts, "ip": h.ip, "user_agent": h.user_agent,
                "lang": None, "types": [], "hit_count": 0, "signals": {},
                "_dt_first": dt,
            }
            order.append(key)

        s = sessions[key]
        s["hit_count"] += 1
        if dt < s["_dt_first"]:
            s["ts_first"] = h.ts
            s["_dt_first"] = dt
        if h.hit_type and h.hit_type not in s["types"]:
            s["types"].append(h.hit_type)

        try:
            parsed = json.loads(h.extra) if h.extra else {}
        except ValueError:
            parsed = {}

        if h.hit_type == "locale" and parsed.get("lang"):
            s["lang"] = parsed.get("lang")

        # geo_watch streams multiple updates per session; keep the most
        # complete one (prefer entries that actually carry a lat/lon).
        if h.hit_type == "geo_watch":
            existing = s["signals"].get("geo_watch")
            if not existing or (parsed.get("lat") and not existing["extra_parsed"].get("lat")):
                s["signals"]["geo_watch"] = {"extra_parsed": parsed}
        elif h.hit_type:
            s["signals"][h.hit_type] = {"extra_parsed": parsed}

    result = []
    for key in order:
        s = sessions[key]
        s["geo"] = _geo_lookup(s["ip"])
        s["ua_parsed"] = generator.parse_ua(s["user_agent"])
        s["is_bot"] = _is_bot(s["user_agent"])
        s.pop("_dt_first", None)
        result.append(s)

    result.sort(key=lambda s: s["ts_first"], reverse=True)
    return result


# ---------------------------------------------------------------------------
# Dashboard / case / generate / triage
# ---------------------------------------------------------------------------

@app.route("/")
@app.route("/dashboard")
def dashboard():
    tokens = Token.query.order_by(Token.created_at.desc()).all()
    for t in tokens:
        t.hit_count = Hit.query.filter_by(token_id=t.token_id).count()
    recent_hits = Hit.query.order_by(Hit.ts.desc()).limit(25).all()
    unique_ips = db.session.query(Hit.ip).distinct().count()
    return render_template("dashboard.html", tokens=tokens, recent_hits=recent_hits, unique_ips=unique_ips)


@app.route("/generate", methods=["GET", "POST"])
def generate():
    if request.method == "GET":
        return render_template("generate.html", token_groups=generator.TOKEN_GROUPS, error=None)

    label = (request.form.get("label") or "").strip()
    target = (request.form.get("target") or "").strip()
    note = (request.form.get("note") or "").strip()
    mode = request.form.get("mode", "create")
    beacon_types = [b for b in request.form.getlist("beacons") if b in generator.TOKEN_TYPES]

    if not beacon_types:
        return render_template(
            "generate.html", token_groups=generator.TOKEN_GROUPS,
            error="Select at least one beacon technique.",
        ), 400

    token_id = secrets.token_hex(4)

    if mode == "inject":
        f = request.files.get("source_html")
        if not f or not f.filename:
            return render_template(
                "generate.html", token_groups=generator.TOKEN_GROUPS,
                error="Upload an HTML file to inject beacons into.",
            ), 400
        raw = f.read()
        if len(raw) > 512_000:
            return render_template(
                "generate.html", token_groups=generator.TOKEN_GROUPS,
                error=f"File too large ({len(raw)//1024} KB). Max 500 KB.",
            ), 400
        source_html = raw.decode("utf-8", errors="replace")
        html = generator.inject_beacons(source_html, token_id, PUBLIC_URL, beacon_types)
        cover = "(injected)"
    else:
        cover = request.form.get("cover", "blank")
        if not label:
            return render_template(
                "generate.html", token_groups=generator.TOKEN_GROUPS,
                error="Give this token a label.",
            ), 400
        html = generator.build_beacon_html(token_id, PUBLIC_URL, beacon_types, cover, label)

    tok = Token(
        token_id=token_id, label=label or None, target=target or None,
        note=note or None, cover=cover, beacons=",".join(beacon_types),
        html_content=html,
    )
    db.session.add(tok)
    db.session.commit()

    return redirect(url_for("case", token_id=token_id))


@app.route("/case/<token_id>")
def case(token_id):
    tok = Token.query.filter_by(token_id=token_id).first_or_404()
    hits = Hit.query.filter_by(token_id=token_id).order_by(Hit.ts.asc()).all()
    sessions = _group_hits_into_sessions(hits)
    return render_template(
        "case.html",
        token=tok,
        sessions=sessions,
        preview_url=f"{PUBLIC_URL}/p/{token_id}",
        beacon_base=f"{PUBLIC_URL}/b/{token_id}",
    )


@app.route("/p/<token_id>")
def preview(token_id):
    """The link you actually send the target — renders the lure inline."""
    tok = Token.query.filter_by(token_id=token_id).first_or_404()
    return Response(tok.html_content or "", mimetype="text/html")


@app.route("/download/<token_id>")
def download(token_id):
    tok = Token.query.filter_by(token_id=token_id).first_or_404()
    buf = io.BytesIO((tok.html_content or "").encode("utf-8"))
    return send_file(
        buf, mimetype="text/html", as_attachment=True,
        download_name=f"{tok.label or token_id}.html",
    )


@app.route("/triage", methods=["GET", "POST"], endpoint="triage")
def triage_view():
    if request.method == "GET":
        return render_template("triage.html", result=None)

    html = request.form.get("html", "")
    f = request.files.get("file")
    if f and f.filename:
        html = f.read().decode("utf-8", errors="replace")

    result = triage.analyse_html(html)
    return render_template("triage.html", result=result)


# ---------------------------------------------------------------------------
# Beacon intake — passive asset GETs + active JS POSTs
# ---------------------------------------------------------------------------

@app.route("/b/<token_id>/test", methods=["GET", "OPTIONS"])
def beacon_test(token_id):
    if request.method == "OPTIONS":
        return Response("", status=204)
    if Token.query.filter_by(token_id=token_id).first() is None:
        abort(404)
    _log_hit(token_id, "backend_test")
    return jsonify({"logged_at": datetime.datetime.utcnow().isoformat()})


@app.route("/b/<token_id>/<beacon_path>", methods=["GET", "POST", "OPTIONS"])
def beacon_intake(token_id, beacon_path):
    # CORS preflight — reply immediately before any DB lookup
    if request.method == "OPTIONS":
        return Response("", status=204)

    if Token.query.filter_by(token_id=token_id).first() is None:
        abort(404)

    if request.method == "POST":
        base = beacon_path.split("&", 1)[0]
        hit_type = ACTIVE_KINDS.get(base)
        if not hit_type:
            abort(404)
        try:
            payload = request.get_json(silent=True) or {}
        except Exception:
            payload = {}
        # generator.py's sendbeacon fragment posts an unload ping to /fp
        # (reusing the fingerprint endpoint) — distinguish it here.
        if base == "fp" and payload.get("ev") == "ul":
            hit_type = "sendbeacon"
        _log_hit(token_id, hit_type, cid=payload.get("cid"), extra=payload)
        return jsonify({"ok": True})

    # GET — passive asset beacon. Match by prefix to tolerate the
    # "&r=<random>" suffix generator.py appends without a "?".
    for prefix, hit_type, mimetype in PASSIVE_KINDS:
        if beacon_path.startswith(prefix):
            _log_hit(token_id, hit_type)
            if mimetype == "image/gif":
                return Response(_PIXEL_GIF, mimetype=mimetype)
            if mimetype == "text/css":
                return Response("body{}", mimetype=mimetype)
            if mimetype == "font/woff2":
                return Response(b"", mimetype=mimetype)
            if mimetype == "application/javascript":
                return Response("", mimetype=mimetype)
    abort(404)


# ---------------------------------------------------------------------------
# JSON API
# ---------------------------------------------------------------------------

@app.route("/api/hits")
def api_hits():
    hits = Hit.query.order_by(Hit.ts.desc()).limit(500).all()
    return jsonify([h.to_dict() for h in hits])


@app.route("/api/tokens")
def api_tokens():
    tokens = Token.query.order_by(Token.created_at.desc()).all()
    return jsonify([t.to_dict() for t in tokens])


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(debug=(APP_ENV != "prod"), port=int(os.environ.get("PORT", 5000)))

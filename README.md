# BEACONLAB

Tracking-pixel / web-beacon research environment. Generates HTML files with
embedded beacons (image pixel, CSS, `@font-face`, prefetch, DNS-prefetch,
iframe, JS fingerprint, WebRTC leak, `sendBeacon` on unload), catches the
callbacks, and shows everything in a case-file dashboard.

Also does DFIR triage on incoming HTML — pastes or uploads, extracts beacons
+ smuggling indicators, scores and classifies.

Built for education, PRP methodology work, canary-token deployment, and
phishing-simulation research. **Do not use against people who haven't
consented.**

---

## Stack

- Flask + Gunicorn (same shape as ORBITCAST / NEXUS)
- SQLite (ephemeral on Railway free tier — see notes)
- IBM Plex Mono / Plex Serif frontend
- Deploys to Railway with the standard Procfile + `railway.json`

## File map

```
app.py                 main Flask app, all routes, beacon endpoints
database.py            SQLite schema + connection helper
generator.py           builds the HTML files (beacon techniques live here)
triage.py              DFIR analyzer for incoming HTML
automate.py            CLI: bulk generate, watch hits, export CSV
templates/             base + dashboard + generate + case + triage
static/style.css       burgundy / off-white case-file aesthetic
Procfile               Railway start command
railway.json           Railway build/deploy config
requirements.txt
.env.example           all env vars documented
campaigns.example.csv  sample bulk-generation spec
```

## Routes

| Route | Purpose |
|---|---|
| `/` | Case registry — every token + recent hits |
| `/generate` | Form: pick label, cover, beacon techniques → generates HTML |
| `/case/<token_id>` | Individual case file — hits, IPs, geo, JS payloads |
| `/download/<token_id>` | Downloads the beacon .html |
| `/triage` | Paste/upload suspect HTML → beacons, smuggling, verdict |
| `/b/<token_id>/px.gif` | Image pixel endpoint (silent 1x1 GIF) |
| `/b/<token_id>/style.css` | CSS beacon |
| `/b/<token_id>/font.woff2` | `@font-face` beacon |
| `/b/<token_id>/preload.js` | Prefetch beacon |
| `/b/<token_id>/fp` (POST) | JS fingerprint intake |
| `/b/<token_id>/webrtc` (POST) | WebRTC STUN leak intake |
| `/api/hits` | JSON feed of all hits |
| `/api/tokens` | JSON feed of all tokens |
| `/health` | Health check for Railway |

## Beacon techniques implemented

All silent (no user prompt), all documented in public threat intel:

- **img_pixel** — classic 1×1 GIF web beacon
- **css** — external stylesheet fetch
- **css_bg** — inline `background-image: url(...)`
- **font** — `@font-face src: url(...)` remote WOFF2
- **prefetch** — `<link rel="prefetch">`
- **dns_prefetch** — DNS-only leak (fires even if HTTP blocked)
- **iframe** — hidden `<iframe>`
- **js_fingerprint** — UA, canvas, WebGL, screen, timezone, plugins
- **webrtc_leak** — real IP behind VPN via STUN candidates
- **sendbeacon** — `navigator.sendBeacon()` on page unload

## Local run

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env    # edit PUBLIC_URL to http://localhost:5000
python app.py
```

Open `http://localhost:5000`. Generate a token, download the HTML, open it in
any browser — hits appear in `/case/<token_id>` within a second.

## Deploy to Railway

1. Push this repo to GitHub.
2. Railway → New Project → Deploy from GitHub → pick the repo.
3. Set env vars in Railway:
   - `PUBLIC_URL` = the Railway domain (e.g. `https://beaconlab.up.railway.app`)
   - `SECRET_KEY` = a random hex string
   - `ADMIN_TOKEN` = optional; if set, gates the dashboard behind `?t=<token>`
4. Deploy. `/health` returns `{status:"ok"}` when live.

**Persistence note:** Railway's default filesystem is ephemeral. Hits and
tokens reset on redeploy. For persistence, add a Railway Volume mounted at
`/data` and set `DB_PATH=/data/beaconlab.db`.

## Automation (`automate.py`)

Three modes:

```bash
# 1. Bulk generation from CSV/JSON spec
python automate.py bulk \
  --spec campaigns.example.csv \
  --host https://beaconlab.up.railway.app \
  --out ./generated

# Produces one .html per row + manifest.json.

# 2. Live hit watcher (tail-style)
python automate.py watch \
  --host https://beaconlab.up.railway.app \
  --interval 5

# 3. Export hits to CSV for analysis
python automate.py export \
  --host https://beaconlab.up.railway.app \
  --out hits.csv
```

## DFIR triage flow

`/triage` accepts a paste or file upload. It:

1. Extracts every external URL (`<img>`, `<link>`, `<script>`, `<iframe>`,
   `url(...)`, `@import`, `@font-face`).
2. Groups by host and flags any `?unique-looking-param=xxxxx` — that's the
   victim ID.
3. Detects JS behaviours: `fetch`, `sendBeacon`, WebRTC, canvas/WebGL
   fingerprinting, `atob`, blob URLs.
4. Scans for HTML-smuggling indicators (base64 blobs → magic byte lookup:
   MZ = PE, PK = ZIP/Office, `%PDF`, ISO, RAR, 7z).
5. Whitelists known benign infrastructure (KnowBe4, Cofense, Canarytokens,
   Mailtrack, HubSpot, SendGrid, GA/GTM, Meta Pixel) so you don't burn hours
   on false positives.
6. Scores and issues a verdict: CLEAN / LOW / MEDIUM / HIGH / CRITICAL.

## Ethics / scope

- Only run against infrastructure you control or against people who have
  given informed consent (phishing simulation, red-team engagement, internal
  awareness training).
- The `ADMIN_TOKEN` gate exists so the dashboard isn't world-readable.
- Nothing here is novel — it's the standard public-domain toolkit that
  Charming Kitten, Nobelium, KnowBe4, Canarytokens, and every marketing
  analytics platform on the internet use. The point is to see it from
  both sides.

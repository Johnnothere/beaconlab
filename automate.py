"""
CLI automation for BEACONLAB.

Bulk-generate tokens from a CSV or JSON campaign spec.
Run this against a deployed instance (Railway or localhost).

Usage:
  python automate.py bulk --spec campaigns.csv --host https://beaconlab.up.railway.app
  python automate.py watch --host https://beaconlab.up.railway.app --token abc123
  python automate.py export --host https://beaconlab.up.railway.app --out hits.csv

Example campaigns.csv:
  label,target,cover,beacons
  Iran-hacktivist-test-1,edo@ict,invoice,"img_pixel,css,js_fingerprint"
  Handala-analyst-check,julia@howintl,docshare,"img_pixel,webrtc_leak"
"""

import argparse
import csv
import json
import sys
import time
from pathlib import Path

import requests


def cmd_bulk(args):
    spec_path = Path(args.spec)
    if not spec_path.exists():
        sys.exit(f"spec not found: {spec_path}")

    rows = []
    if spec_path.suffix.lower() == ".json":
        rows = json.loads(spec_path.read_text())
    else:
        with spec_path.open() as f:
            rows = list(csv.DictReader(f))

    out_dir = Path(args.out or "generated")
    out_dir.mkdir(exist_ok=True)
    session = requests.Session()

    results = []
    for i, row in enumerate(rows, 1):
        beacons = [b.strip() for b in row.get("beacons", "img_pixel").split(",")]
        form = {
            "label": row.get("label", f"auto-{i}"),
            "target": row.get("target", ""),
            "note": row.get("note", ""),
            "cover": row.get("cover", "invoice"),
        }
        data = list(form.items()) + [("beacons", b) for b in beacons]

        r = session.post(
            f"{args.host.rstrip('/')}/generate",
            data=data,
            allow_redirects=False,
            headers={"X-Admin-Token": args.token} if args.token else {},
        )
        if r.status_code not in (302, 303):
            print(f"[{i}] FAIL {r.status_code}: {form['label']}")
            continue
        token_id = r.headers["Location"].rstrip("/").split("/")[-1]

        dl = session.get(
            f"{args.host.rstrip('/')}/download/{token_id}",
            headers={"X-Admin-Token": args.token} if args.token else {},
        )
        out_file = out_dir / f"{form['label']}_{token_id}.html".replace(" ", "_")
        out_file.write_bytes(dl.content)
        print(f"[{i}] OK  {token_id}  →  {out_file}")
        results.append({"label": form["label"], "token_id": token_id, "file": str(out_file)})

    manifest = out_dir / "manifest.json"
    manifest.write_text(json.dumps(results, indent=2))
    print(f"\nDone. {len(results)} tokens. Manifest: {manifest}")


def cmd_watch(args):
    """Tail the API for new hits — poor man's live monitor."""
    seen = set()
    while True:
        try:
            r = requests.get(
                f"{args.host.rstrip('/')}/api/hits",
                params={"token_id": args.token} if args.token else {},
                headers={"X-Admin-Token": args.admin_token} if args.admin_token else {},
                timeout=10,
            )
            for hit in reversed(r.json()):
                key = f"{hit['id']}"
                if key in seen:
                    continue
                seen.add(key)
                geo = json.loads(hit.get("geo") or "{}")
                loc = f"{geo.get('city','?')}, {geo.get('country','?')}"
                print(f"{hit['ts'][:19]}  {hit['hit_type']:16}  "
                      f"{hit['ip']:15}  {loc:30}  → {hit['token_id']}")
        except Exception as e:
            print(f"! {e}", file=sys.stderr)
        time.sleep(args.interval)


def cmd_export(args):
    r = requests.get(
        f"{args.host.rstrip('/')}/api/hits",
        params={"limit": 500},
        headers={"X-Admin-Token": args.admin_token} if args.admin_token else {},
        timeout=15,
    )
    hits = r.json()
    if not hits:
        print("no hits.")
        return
    fields = ["ts", "token_id", "hit_type", "ip", "user_agent",
              "accept_language", "referer", "geo", "extra"]
    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for h in hits:
            w.writerow({k: h.get(k, "") for k in fields})
    print(f"exported {len(hits)} hits → {args.out}")


def main():
    ap = argparse.ArgumentParser(description="BEACONLAB automation")
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("bulk", help="bulk-generate tokens from spec file")
    b.add_argument("--spec", required=True)
    b.add_argument("--host", required=True)
    b.add_argument("--token", help="admin token if configured")
    b.add_argument("--out", help="output dir")
    b.set_defaults(fn=cmd_bulk)

    w = sub.add_parser("watch", help="tail hits in real time")
    w.add_argument("--host", required=True)
    w.add_argument("--token", help="filter by token_id")
    w.add_argument("--admin-token")
    w.add_argument("--interval", type=int, default=5)
    w.set_defaults(fn=cmd_watch)

    e = sub.add_parser("export", help="dump hits to CSV")
    e.add_argument("--host", required=True)
    e.add_argument("--out", default="hits.csv")
    e.add_argument("--admin-token")
    e.set_defaults(fn=cmd_export)

    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()

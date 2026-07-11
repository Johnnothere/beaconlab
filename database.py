"""
BEACONLAB — SQLite schema.

Token  = one generated/injected lure (a row per /generate submission).
Hit    = one HTTP request against a token's /b/<token_id>/... endpoints,
         whether a passive asset load (img_pixel, css, ...) or an active
         JS beacon POST (fingerprint, behaviour, webrtc, geo, ...).

Sessions shown on the case page are not stored — they're reconstructed
at request time in app.py by grouping Hits (see group_hits_into_sessions).
"""

from flask_sqlalchemy import SQLAlchemy
import datetime

db = SQLAlchemy()


def _now():
    return datetime.datetime.utcnow().isoformat()


class Token(db.Model):
    __tablename__ = "tokens"

    id = db.Column(db.Integer, primary_key=True)
    token_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    label = db.Column(db.String(200))
    target = db.Column(db.String(200))
    note = db.Column(db.Text)
    cover = db.Column(db.String(40))
    beacons = db.Column(db.Text, default="")          # comma-separated beacon keys
    html_content = db.Column(db.Text)                  # the generated/injected lure HTML
    created_at = db.Column(db.String(40), default=_now)

    def to_dict(self):
        return {
            "token_id": self.token_id,
            "label": self.label,
            "target": self.target,
            "cover": self.cover,
            "beacons": self.beacons.split(",") if self.beacons else [],
            "created_at": self.created_at,
        }


class Hit(db.Model):
    __tablename__ = "hits"

    id = db.Column(db.Integer, primary_key=True)
    token_id = db.Column(db.String(32), db.ForeignKey("tokens.token_id"), nullable=False, index=True)
    ts = db.Column(db.String(40), default=_now, index=True)
    hit_type = db.Column(db.String(40))                # img_pixel, js_fingerprint, geo_watch, backend_test, ...
    cid = db.Column(db.String(20), index=True)          # per-page-load session id from generator.py's _cid, if present
    ip = db.Column(db.String(64))
    user_agent = db.Column(db.Text)
    referer = db.Column(db.Text)
    extra = db.Column(db.Text, default="{}")            # raw JSON payload for the beacon type

    def to_dict(self):
        return {
            "token_id": self.token_id,
            "ts": self.ts,
            "hit_type": self.hit_type,
            "cid": self.cid,
            "ip": self.ip,
            "user_agent": self.user_agent,
            "referer": self.referer,
        }

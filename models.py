import json
from datetime import datetime, timedelta, timezone

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app
from flask_bcrypt import Bcrypt
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import inspect, text

db = SQLAlchemy()
bcrypt = Bcrypt()


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def get_fernet() -> Fernet:
    return Fernet(current_app.config["ENCRYPTION_KEY"].encode())


class User(db.Model):
    __tablename__ = "users"
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(50), unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at    = db.Column(db.DateTime, default=utcnow)
    is_active     = db.Column(db.Boolean, default=True)
    email_verified = db.Column(db.Boolean, default=False, nullable=False, server_default=db.false())
    # Bumped on password change/reset: every JWT carrying an older version is rejected.
    token_version = db.Column(db.Integer, default=0, nullable=False, server_default=text("0"))
    scans         = db.relationship("ScanHistory", backref="user", lazy=True, cascade="all, delete-orphan")
    api_keys      = db.relationship("APIKey", backref="user", lazy=True, uselist=False, cascade="all, delete-orphan")

    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {"id": self.id, "username": self.username, "email": self.email,
                "email_verified": bool(self.email_verified), "created_at": str(self.created_at)}


class ScanHistory(db.Model):
    __tablename__ = "scan_history"
    id          = db.Column(db.Integer, primary_key=True)
    user_id     = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    target      = db.Column(db.String(255), nullable=False)
    scan_type   = db.Column(db.String(50), nullable=False)
    modules     = db.Column(db.String(255))
    result_json = db.Column(db.Text)
    created_at  = db.Column(db.DateTime, default=utcnow, index=True)
    findings    = db.Column(db.Integer, default=0)
    # Background job state
    status         = db.Column(db.String(20), default="done", nullable=False, server_default="done")
    current_module = db.Column(db.String(50))
    error          = db.Column(db.Text)
    finished_at    = db.Column(db.DateTime)

    @property
    def results(self) -> dict:
        try:
            return json.loads(self.result_json or "{}")
        except ValueError:
            return {}

    def to_dict(self, with_results=False):
        d = {"id": self.id, "target": self.target, "scan_type": self.scan_type,
             "modules": self.modules, "findings": self.findings, "status": self.status,
             "error": self.error, "created_at": str(self.created_at),
             "finished_at": str(self.finished_at) if self.finished_at else None}
        if with_results:
            d["results"] = self.results
        return d


class APIKey(db.Model):
    __tablename__ = "api_keys"
    id              = db.Column(db.Integer, primary_key=True)
    user_id         = db.Column(db.Integer, db.ForeignKey("users.id"), unique=True)
    shodan_enc      = db.Column(db.Text)
    virustotal_enc  = db.Column(db.Text)
    hibp_enc        = db.Column(db.Text)
    updated_at      = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    def _encrypt(self, value):
        if not value:
            return None
        return get_fernet().encrypt(value.encode()).decode()

    def _decrypt(self, value):
        if not value:
            return ""
        try:
            return get_fernet().decrypt(value.encode()).decode()
        except (InvalidToken, ValueError):
            current_app.logger.warning("Could not decrypt a stored API key (ENCRYPTION_KEY changed?)")
            return ""

    def set_shodan(self, key):     self.shodan_enc     = self._encrypt(key)
    def set_virustotal(self, key): self.virustotal_enc = self._encrypt(key)
    def set_hibp(self, key):       self.hibp_enc       = self._encrypt(key)
    def get_shodan(self):          return self._decrypt(self.shodan_enc)
    def get_virustotal(self):      return self._decrypt(self.virustotal_enc)
    def get_hibp(self):            return self._decrypt(self.hibp_enc)


class TokenBlocklist(db.Model):
    """Revoked JWTs. Stored in the database so logouts survive restarts and work across workers."""
    __tablename__ = "token_blocklist"
    id         = db.Column(db.Integer, primary_key=True)
    jti        = db.Column(db.String(64), unique=True, nullable=False, index=True)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utcnow)


# ── lightweight schema upgrade ─────────────────────────────────────────
# Adds columns introduced after v1 to existing databases. For larger schema
# changes, switch to Alembic (Flask-Migrate).
_ADDED_COLUMNS = {
    "users": {
        "email_verified": "BOOLEAN NOT NULL DEFAULT FALSE",
        "token_version": "INTEGER NOT NULL DEFAULT 0",
    },
    "scan_history": {
        "status": "VARCHAR(20) NOT NULL DEFAULT 'done'",
        "current_module": "VARCHAR(50)",
        "error": "TEXT",
        "finished_at": "TIMESTAMP",
    },
}


def upgrade_schema():
    db.create_all()
    insp = inspect(db.engine)
    with db.engine.begin() as conn:
        for table, cols in _ADDED_COLUMNS.items():
            existing = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols.items():
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
        # Jobs that were running when the process died will never finish.
        # Only touch jobs older than the longest possible scan, so a restarting
        # worker never fails jobs that another live worker is still running.
        cutoff = utcnow() - timedelta(minutes=current_app.config["STALE_SCAN_MINUTES"])
        conn.execute(text("UPDATE scan_history SET status='error', error='Interrupted by a server restart. Please run it again.' "
                          "WHERE status IN ('queued','running') AND created_at < :cutoff"), {"cutoff": cutoff})

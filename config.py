"""Configuration.

APP_ENV=production  -> SECRET_KEY, JWT_SECRET_KEY and ENCRYPTION_KEY are required;
                       the app refuses to start without them.
APP_ENV=development -> missing secrets are generated once and persisted to
                       instance/dev_secrets.json so they survive restarts
                       (saved API keys stay decryptable).
"""
import base64
import json
import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"

# ── Module constants (used by modules/*) ───────────────────────────────
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
REQUEST_TIMEOUT = 10
RATE_LIMIT_DELAY = 0.5
SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "api", "dev", "staging", "admin",
    "blog", "shop", "vpn", "remote", "portal", "app", "test",
    "smtp", "pop", "imap", "webmail", "ns1", "ns2", "cdn",
]

# ── Environment ───────────────────────────────────────────────────────
APP_ENV = os.getenv("APP_ENV", os.getenv("FLASK_ENV", "development")).lower()
IS_PRODUCTION = APP_ENV == "production"
IS_TESTING = APP_ENV == "testing"

_PLACEHOLDER_PREFIXES = ("change-this", "your_", "dev-secret", "dev-jwt")


class ConfigError(RuntimeError):
    pass


def _is_placeholder(value: str) -> bool:
    return not value or value.lower().startswith(_PLACEHOLDER_PREFIXES)


def _valid_fernet_key(value: str) -> bool:
    try:
        return len(base64.urlsafe_b64decode(value.encode())) == 32
    except Exception:
        return False


def _dev_secret(name: str, factory) -> str:
    path = INSTANCE_DIR / "dev_secrets.json"
    data = {}
    if path.exists():
        try:
            data = json.loads(path.read_text())
        except Exception:
            data = {}
    if name not in data:
        data[name] = factory()
        INSTANCE_DIR.mkdir(exist_ok=True)
        path.write_text(json.dumps(data, indent=2))
    return data[name]


def _secret(name: str, factory, validator=None) -> str:
    value = os.getenv(name, "").strip()
    ok = not _is_placeholder(value) and (validator is None or validator(value))
    if ok:
        return value
    if IS_PRODUCTION:
        raise ConfigError(
            f"{name} is missing or invalid. Set it in the environment before starting in production "
            f"(see .env.example for how to generate it)."
        )
    return _dev_secret(name, factory)


def _database_url() -> str:
    url = os.getenv("DATABASE_URL", "").strip()
    if not url:
        if IS_PRODUCTION:
            raise ConfigError("DATABASE_URL is required in production (use PostgreSQL).")
        INSTANCE_DIR.mkdir(exist_ok=True)
        return f"sqlite:///{(INSTANCE_DIR / 'osint_toolkit.db').as_posix()}"
    # Railway / Heroku hand out postgres:// URLs; SQLAlchemy wants postgresql+psycopg://
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url[len("postgres://"):]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


def load_app_config() -> dict:
    """Flask config dict. Raises ConfigError in production when something essential is missing."""
    token_hex = lambda: os.urandom(32).hex()  # noqa: E731
    fernet = lambda: base64.urlsafe_b64encode(os.urandom(32)).decode()  # noqa: E731
    return {
        "APP_ENV": APP_ENV,
        "SECRET_KEY": _secret("SECRET_KEY", token_hex),
        "JWT_SECRET_KEY": _secret("JWT_SECRET_KEY", token_hex),
        "ENCRYPTION_KEY": _secret("ENCRYPTION_KEY", fernet, _valid_fernet_key),
        "SQLALCHEMY_DATABASE_URI": _database_url(),
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        "SQLALCHEMY_ENGINE_OPTIONS": {"pool_pre_ping": True},
        "MAX_CONTENT_LENGTH": 16 * 1024 * 1024,
        # Auth: httpOnly cookies + CSRF double-submit. Headers still accepted for API clients.
        "JWT_TOKEN_LOCATION": ["cookies", "headers"],
        "JWT_ACCESS_TOKEN_EXPIRES": timedelta(minutes=_int("ACCESS_TOKEN_MINUTES", 30)),
        "JWT_REFRESH_TOKEN_EXPIRES": timedelta(days=_int("REFRESH_TOKEN_DAYS", 14)),
        "JWT_COOKIE_SECURE": IS_PRODUCTION,
        "JWT_COOKIE_SAMESITE": "Lax",
        "JWT_COOKIE_CSRF_PROTECT": True,
        "JWT_ACCESS_COOKIE_PATH": "/",
        "JWT_REFRESH_COOKIE_PATH": "/api/auth",
        "JWT_REFRESH_CSRF_COOKIE_PATH": "/",
        "JWT_SESSION_COOKIE": False,
        # Infra
        "REDIS_URL": os.getenv("REDIS_URL", "").strip(),
        "CORS_ORIGINS": [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()],
        "TRUST_PROXY": _int("TRUST_PROXY", 1 if IS_PRODUCTION else 0),
        "SCAN_WORKERS": _int("SCAN_WORKERS", 4),
        "DAILY_SCAN_QUOTA": _int("DAILY_SCAN_QUOTA", 50),
        # Turn off on a public site: strangers could use it to scan hosts they don't own.
        "ENABLE_PORT_SCAN": os.getenv("ENABLE_PORT_SCAN", "true").lower() == "true",
        # Unfinished scans older than this are marked as interrupted at startup.
        "STALE_SCAN_MINUTES": _int("STALE_SCAN_MINUTES", 60),
        "REQUIRE_EMAIL_VERIFICATION": os.getenv("REQUIRE_EMAIL_VERIFICATION", "false").lower() == "true",
        "PUBLIC_BASE_URL": (os.getenv("PUBLIC_BASE_URL") or os.getenv("RENDER_EXTERNAL_URL")  # set by Render
                            or "http://127.0.0.1:5000").rstrip("/"),
        # Email
        "SMTP_HOST": os.getenv("SMTP_HOST", ""),
        "SMTP_PORT": _int("SMTP_PORT", 587),
        "SMTP_USER": os.getenv("SMTP_USER", ""),
        "SMTP_PASSWORD": os.getenv("SMTP_PASSWORD", ""),
        "SMTP_FROM": os.getenv("SMTP_FROM", "OSINT Toolkit <no-reply@localhost>"),
        "SMTP_USE_SSL": os.getenv("SMTP_USE_SSL", "false").lower() == "true",
        # Monitoring
        "SENTRY_DSN": os.getenv("SENTRY_DSN", ""),
        "LOG_LEVEL": os.getenv("LOG_LEVEL", "INFO").upper(),
    }

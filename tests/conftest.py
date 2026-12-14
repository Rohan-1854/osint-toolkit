import base64
import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_db_dir = tempfile.mkdtemp(prefix="osint_test_")
os.environ.update({
    "APP_ENV": "testing",
    "DATABASE_URL": f"sqlite:///{Path(_db_dir, 'test.db').as_posix()}",
    "SECRET_KEY": "t" * 64,
    "JWT_SECRET_KEY": "j" * 64,
    "ENCRYPTION_KEY": base64.urlsafe_b64encode(b"k" * 32).decode(),
    "DAILY_SCAN_QUOTA": "3",
    "SMTP_HOST": "",
})

import app as app_module  # noqa: E402
import jobs  # noqa: E402
from models import db  # noqa: E402


@pytest.fixture()
def app():
    flask_app = app_module.app
    flask_app.config.update(TESTING=True, SCANS_SYNC=True)
    with flask_app.app_context():
        db.drop_all()
        db.create_all()
    yield flask_app
    with flask_app.app_context():
        db.session.remove()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def fake_modules(monkeypatch):
    """Replace network-touching scan modules with instant fakes."""
    fakes = {
        "whois": lambda d, k: {"status": "success", "data": {"registrar": "Example Registrar", "org": "Example"}},
        "dns": lambda d, k: {"status": "success", "data": {"A": ["93.184.216.34"]}},
        "headers": lambda d, k: {"status": "success", "data": {"grade": "C", "score": 3, "present": {},
                                                            "missing": [{"header": "CSP", "desc": "x", "severity": "high"}]}},
        "ports": lambda d, k: {"status": "success", "data": {"total_open": 2, "open_ports": [{"port": 22, "service": "SSH", "risky": False}]}},
        "shodan": lambda d, k: {"status": "skipped", "reason": "No key"},
    }
    monkeypatch.setattr(jobs, "MODULES", fakes)
    monkeypatch.setattr(jobs, "ALL_MODULES", list(fakes))
    # Domain validation resolves DNS; pretend everything is public.
    monkeypatch.setattr("utils.net.resolve_host", lambda host: ["93.184.216.34"])
    return fakes


def csrf(client, name="csrf_access_token"):
    cookie = client.get_cookie(name)
    return {"X-CSRF-TOKEN": cookie.value} if cookie else {}


def register(client, username="alice", email="alice@example.test", password="Str0ngPass!"):
    return client.post("/api/auth/register", json={"username": username, "email": email, "password": password})

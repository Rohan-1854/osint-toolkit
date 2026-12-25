"""Settings used on the free public deployment (render.yaml)."""
from datetime import timedelta

import pytest
from conftest import csrf, register

from models import ScanHistory, User, db, upgrade_schema, utcnow


@pytest.fixture()
def public(app, monkeypatch):
    monkeypatch.setitem(app.config, "ENABLE_PORT_SCAN", False)
    return app


def _scan(client, modules):
    return client.post("/api/osint/scan", json={"domain": "example.com", "modules": modules}, headers=csrf(client))


def test_port_scanner_is_refused(public, client):
    register(client)
    r = client.post("/api/ports/scan", json={"host": "example.com"}, headers=csrf(client))
    assert r.status_code == 403 and "turned off" in r.json["error"]


def test_full_scan_skips_ports(public, client, fake_modules):
    register(client)
    r = _scan(client, "all")
    assert r.status_code == 202 and "ports" not in r.json["modules"] and "whois" in r.json["modules"]


def test_ports_only_scan_is_refused(public, client, fake_modules):
    register(client)
    assert _scan(client, "ports").status_code == 403


def test_page_shows_port_scanner_state(app, client, monkeypatch):
    assert b'data-port-scan="on"' in client.get("/").data
    monkeypatch.setitem(app.config, "ENABLE_PORT_SCAN", False)
    page = client.get("/").data
    assert b'data-port-scan="off"' in page and b"Port scanning is turned off" in page


def test_only_stale_scans_are_marked_interrupted(app, client, monkeypatch):
    register(client)
    monkeypatch.setitem(app.config, "STALE_SCAN_MINUTES", 10)
    with app.app_context():
        uid = User.query.first().id
        for age in (11, 2):
            db.session.add(ScanHistory(user_id=uid, target=f"{age}.example", scan_type="osint", status="running",
                                       created_at=utcnow() - timedelta(minutes=age)))
        db.session.commit()
        upgrade_schema()
        db.session.expire_all()
        got = {s.target: s.status for s in ScanHistory.query.all()}
    assert got == {"11.example": "error", "2.example": "running"}

import io
import os

from conftest import csrf, register
from PIL import Image

import app as app_module


def start(client, domain="example.com", modules="all"):
    return client.post("/api/osint/scan", json={"domain": domain, "modules": modules}, headers=csrf(client))


def test_scan_requires_login(client, fake_modules):
    assert client.post("/api/osint/scan", json={"domain": "example.com"}).status_code == 401


def test_scan_runs_as_job_and_is_reopenable(client, fake_modules):
    register(client)
    r = start(client)
    assert r.status_code == 202
    sid = r.json["scan_id"]
    detail = client.get(f"/api/scans/{sid}").json
    assert detail["status"] == "done"
    assert set(detail["results"]) == {"whois", "dns", "headers", "ports", "shodan"}
    assert detail["findings"] == 1 + 2  # one missing header + two open ports
    assert client.get("/api/scans").json[0]["id"] == sid


def test_stream_replays_finished_scan(client, fake_modules):
    register(client)
    sid = start(client, modules="whois,dns").json["scan_id"]
    body = client.get(f"/api/osint/scan/{sid}/stream").get_data(as_text=True)
    assert body.count("event: module_done") == 2
    assert "event: complete" in body


def test_module_crash_does_not_kill_scan(client, fake_modules):
    def boom(d, k):
        raise RuntimeError("module exploded")
    fake_modules["dns"] = boom
    register(client)
    sid = start(client, modules="whois,dns").json["scan_id"]
    d = client.get(f"/api/scans/{sid}").json
    assert d["status"] == "done"
    assert d["results"]["dns"]["status"] == "error"


def test_scans_are_private_to_their_owner(client, app, fake_modules):
    register(client)
    sid = start(client).json["scan_id"]
    other = app.test_client()
    register(other, "bob", "bob@example.test")
    assert other.get(f"/api/scans/{sid}").status_code == 404
    assert other.get(f"/api/scans/{sid}/report.pdf").status_code == 404
    assert other.get(f"/api/osint/scan/{sid}/stream").status_code == 404


def test_daily_quota(client, fake_modules):
    register(client)
    for _ in range(3):
        assert start(client).status_code == 202
    r = start(client)
    assert r.status_code == 429 and "quota" in r.json["error"].lower()


def test_pdf_report(client, fake_modules):
    register(client)
    sid = start(client).json["scan_id"]
    r = client.get(f"/api/scans/{sid}/report.pdf")
    assert r.status_code == 200 and r.data[:4] == b"%PDF"


def test_delete_scan(client, fake_modules):
    register(client)
    sid = start(client).json["scan_id"]
    assert client.delete(f"/api/scans/{sid}", headers=csrf(client)).status_code == 200
    assert client.get(f"/api/scans/{sid}").status_code == 404


def test_invalid_domain_rejected(client, fake_modules):
    register(client)
    assert start(client, domain="not a domain").status_code == 400


def _png():
    buf = io.BytesIO()
    Image.new("RGB", (4, 4), "red").save(buf, "PNG")
    buf.seek(0)
    return buf


def test_uploads_use_random_temp_names_and_are_deleted(client, monkeypatch):
    register(client)
    seen = []

    def fake_exif(path):
        seen.append(path)
        assert os.path.exists(path)
        return {"status": "success", "data": {}}

    monkeypatch.setattr(app_module.exif_extractor, "run", fake_exif)
    for _ in range(2):
        r = client.post("/api/image/upload", data={"tool": "exif", "file": (_png(), "photo.png")},
                        headers=csrf(client), content_type="multipart/form-data")
        assert r.status_code == 200
    assert len(seen) == 2 and seen[0] != seen[1]
    assert all("photo" not in os.path.basename(p) for p in seen)
    assert not any(os.path.exists(p) for p in seen)


def test_non_image_upload_rejected(client):
    register(client)
    r = client.post("/api/image/upload", data={"tool": "exif", "file": (io.BytesIO(b"<?php evil ?>"), "x.png")},
                    headers=csrf(client), content_type="multipart/form-data")
    assert r.status_code == 400


def test_healthz(client):
    assert client.get("/healthz").json == {"status": "ok"}

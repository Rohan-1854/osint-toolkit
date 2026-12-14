from conftest import csrf, register

from modules import dns_enum


def test_dns_falls_back_to_doh_when_port_53_is_blocked(monkeypatch):
    def timeout(domain, rtype, lifetime=4.0):
        raise dns_enum._Timeout()
    monkeypatch.setattr(dns_enum, "query_do53", timeout)
    monkeypatch.setattr(dns_enum, "query_doh", lambda d, t: ["93.184.216.34"] if t == "A" else [])
    monkeypatch.setattr(dns_enum, "RATE_LIMIT_DELAY", 0)
    r = dns_enum.run("example.com")
    assert r["status"] == "success" and r["resolver"] == "dns-over-https"
    assert r["data"] == {"A": ["93.184.216.34"]}


def test_dns_reports_error_instead_of_no_records_when_everything_fails(monkeypatch):
    def timeout(domain, rtype, lifetime=4.0):
        raise dns_enum._Timeout()

    def doh_down(domain, rtype):
        raise RuntimeError("offline")
    monkeypatch.setattr(dns_enum, "query_do53", timeout)
    monkeypatch.setattr(dns_enum, "query_doh", doh_down)
    r = dns_enum.run("example.com")
    assert r["status"] == "error" and "offline" in r["error"]


def test_port_scan_private_ip_gives_clear_error(client):
    register(client)
    r = client.post("/api/ports/scan", json={"host": "127.0.0.1"}, headers=csrf(client))
    assert r.status_code == 400 and "Private" in r.json["error"]

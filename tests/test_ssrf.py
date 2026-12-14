import socket

import pytest

from utils import net
from utils.validator import validate_domain, validate_ip, validate_url


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "0.0.0.0"])
def test_non_public_ip_literals_are_rejected(ip):
    ok, _ = validate_ip(ip)
    assert not ok


def test_public_ip_is_accepted():
    assert validate_ip("8.8.8.8") == (True, "8.8.8.8")


def test_domain_resolving_to_loopback_is_blocked(monkeypatch):
    monkeypatch.setattr(net, "resolve_host", lambda host: ["127.0.0.1"])
    ok, msg = validate_domain("evil-rebind.example.com")
    assert not ok and "SSRF" in msg


def test_domain_with_any_private_address_is_blocked(monkeypatch):
    monkeypatch.setattr(net, "resolve_host", lambda host: ["93.184.216.34", "169.254.169.254"])
    assert not validate_domain("mixed.example.com")[0]


def test_public_domain_passes(monkeypatch):
    monkeypatch.setattr(net, "resolve_host", lambda host: ["93.184.216.34"])
    assert validate_domain("https://Example.com/path") == (True, "example.com")


def test_unresolvable_domain_is_allowed_for_passive_lookups(monkeypatch):
    def boom(host):
        raise socket.gaierror("nope")
    monkeypatch.setattr(net, "resolve_host", boom)
    assert validate_domain("does-not-exist-123.example")[0]
    assert validate_url("http://taken-down-phish.example/login")[0]


def test_url_to_metadata_service_is_blocked():
    assert not validate_url("http://169.254.169.254/latest/meta-data/")[0]


def test_localhost_names_are_blocked():
    assert not validate_url("http://localhost:8080/")[0]


class _Resp:
    def __init__(self, status, location=None, body=b"ok"):
        self.status_code = status
        self.headers = {"Location": location} if location else {}
        self.is_redirect = location is not None
        self._body = body

    def iter_content(self, n):
        yield self._body

    def close(self):
        pass

    @property
    def content(self):  # mirrors requests.Response, which serves the buffered _content
        return self._content


def test_safe_get_blocks_redirect_into_internal_network(monkeypatch):
    calls = []

    def fake_get(url, **kw):
        calls.append(url)
        assert kw["allow_redirects"] is False
        return _Resp(302, "http://169.254.169.254/latest/meta-data/")

    def resolve(host):
        return ["169.254.169.254"] if host == "169.254.169.254" else ["93.184.216.34"]

    monkeypatch.setattr(net.requests, "get", fake_get)
    monkeypatch.setattr(net, "resolve_host", resolve)
    with pytest.raises(net.UnsafeTargetError):
        net.safe_get("https://public.example.com/")
    assert calls == ["https://public.example.com/"]  # the internal hop was never requested


def test_safe_get_follows_public_redirects_and_caps_body(monkeypatch):
    seq = iter([_Resp(301, "/next"), _Resp(200, body=b"x" * 100)])
    monkeypatch.setattr(net.requests, "get", lambda url, **kw: next(seq))
    monkeypatch.setattr(net, "resolve_host", lambda host: ["93.184.216.34"])
    r = net.safe_get("https://public.example.com/", max_bytes=10)
    assert r.content == b"x" * 10

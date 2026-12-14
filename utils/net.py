"""Network helpers that keep outbound requests away from internal addresses (SSRF).

Every hostname is resolved and *all* of its addresses must be public
(ipaddress.is_global) before we connect. HTTP redirects are followed by hand
so that each hop is re-checked: a public site cannot bounce us to
169.254.169.254 or localhost.
"""
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests

DEFAULT_UA = "Mozilla/5.0 (compatible; OSINTToolkit/2.0; +https://github.com/Rohan-1854/osint-toolkit)"


class UnsafeTargetError(ValueError):
    """Raised when a target resolves to a private, loopback or otherwise non-public address."""


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def resolve_host(host: str) -> list[str]:
    """Return every address the host resolves to (deduplicated, order kept)."""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    seen = []
    for info in infos:
        ip = info[4][0].split("%")[0]
        if ip not in seen:
            seen.append(ip)
    return seen


def assert_public_host(host: str) -> list[str]:
    """Resolve host and raise UnsafeTargetError unless every address is public."""
    host = (host or "").strip().strip("[]").lower()
    if not host:
        raise UnsafeTargetError("Empty host")
    try:
        ips = [host] if _is_ip_literal(host) else resolve_host(host)
    except socket.gaierror:
        raise UnsafeTargetError(f"{host} does not resolve")
    bad = [ip for ip in ips if not is_public_ip(ip)]
    if bad:
        raise UnsafeTargetError(f"{host} resolves to a non-public address ({bad[0]}): blocked for SSRF protection")
    return ips


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def safe_get(url: str, *, timeout: float = 10, max_redirects: int = 5, headers: dict | None = None,
             max_bytes: int = 5 * 1024 * 1024, **kwargs) -> requests.Response:
    """requests.get that validates every hop and caps the body size."""
    hdrs = {"User-Agent": DEFAULT_UA, **(headers or {})}
    current = url
    for _ in range(max_redirects + 1):
        parsed = urlparse(current)
        if parsed.scheme not in ("http", "https"):
            raise UnsafeTargetError(f"Blocked URL scheme: {parsed.scheme!r}")
        assert_public_host(parsed.hostname or "")
        resp = requests.get(current, timeout=timeout, headers=hdrs, allow_redirects=False, stream=True, **kwargs)
        if resp.is_redirect and resp.headers.get("Location"):
            current = urljoin(current, resp.headers["Location"])
            resp.close()
            continue
        # Read at most max_bytes so a hostile server can't exhaust memory.
        body = b""
        for chunk in resp.iter_content(64 * 1024):
            body += chunk
            if len(body) > max_bytes:
                break
        resp._content = body[:max_bytes]
        resp._content_consumed = True
        return resp
    raise UnsafeTargetError("Too many redirects")

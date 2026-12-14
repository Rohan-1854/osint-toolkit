import re
import ipaddress
import validators
import bleach
from utils.net import assert_public_host, is_public_ip, UnsafeTargetError
from urllib.parse import urlparse

MAX_DOMAIN_LEN = 253
MAX_URL_LEN    = 2048
MAX_IP_LEN     = 45
MAX_TEXT_LEN   = 500

def is_private_or_blocked(value: str) -> bool:
    """True if value is (or resolves to) a non-public address.

    Hostnames that do not resolve are *not* blocked: there is nothing to
    connect to, and passive lookups (WHOIS, phishing heuristics) still work.
    """
    v = (value or "").lower().strip().strip("[]")
    if not v:
        return True
    if v in ("localhost", "metadata.google.internal") or v.endswith((".localhost", ".internal", ".local", ".localdomain", ".home.arpa")):
        return True
    try:
        assert_public_host(v)
    except UnsafeTargetError as e:
        return "does not resolve" not in str(e)
    return False

def validate_domain(domain: str) -> tuple[bool, str]:
    if not domain:
        return False, "Domain cannot be empty"
    domain = domain.strip().lower()
    domain = re.sub(r"^https?://", "", domain).strip("/").split("/")[0]
    if len(domain) > MAX_DOMAIN_LEN:
        return False, f"Domain too long (max {MAX_DOMAIN_LEN} chars)"
    if not re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$", domain):
        return False, "Invalid domain format"
    if is_private_or_blocked(domain):
        return False, "Domain resolves to a private/reserved address (blocked for SSRF protection)"
    return True, domain

def validate_url(url: str) -> tuple[bool, str]:
    if not url:
        return False, "URL cannot be empty"
    url = url.strip()
    if len(url) > MAX_URL_LEN:
        return False, f"URL too long (max {MAX_URL_LEN} chars)"
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    if not validators.url(url):
        return False, "Invalid URL format"
    parsed = urlparse(url)
    if is_private_or_blocked(parsed.hostname or ""):
        return False, "URL points to a private/reserved address (blocked for SSRF protection)"
    return True, url

def validate_ip(ip: str) -> tuple[bool, str]:
    if not ip:
        return False, "IP cannot be empty"
    ip = ip.strip()
    if len(ip) > MAX_IP_LEN:
        return False, "IP address too long"
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False, "Invalid IP address format"
    if not is_public_ip(ip):
        return False, "Private/reserved IP addresses are not allowed"
    return True, ip

def validate_hash(h: str) -> tuple[bool, str]:
    if not h:
        return False, "Hash cannot be empty"
    h = h.strip().lower()
    if not re.match(r"^[a-f0-9]{32,128}$", h):
        return False, "Invalid hash format (must be hex, 32-128 chars)"
    return True, h

def validate_username_query(username: str) -> tuple[bool, str]:
    if not username:
        return False, "Username cannot be empty"
    username = username.strip()
    if len(username) > 50:
        return False, "Username too long (max 50 chars)"
    if not re.match(r"^[a-zA-Z0-9_.\-]+$", username):
        return False, "Username contains invalid characters"
    return True, username

def validate_text(text: str, max_len: int = MAX_TEXT_LEN) -> tuple[bool, str]:
    if not text:
        return False, "Text cannot be empty"
    text = bleach.clean(text.strip(), tags=[], strip=True)
    if len(text) > max_len:
        return False, f"Text too long (max {max_len} chars)"
    return True, text

def validate_password_strength(password: str) -> tuple[bool, str]:
    if len(password) < 8:
        return False, "Password must be at least 8 characters"
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter"
    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one number"
    return True, "Password is strong enough"

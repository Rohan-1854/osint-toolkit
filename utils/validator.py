import re
import ipaddress
import validators
import bleach
from urllib.parse import urlparse

MAX_DOMAIN_LEN = 253
MAX_URL_LEN    = 2048
MAX_IP_LEN     = 45
MAX_TEXT_LEN   = 500

BLOCKED_DOMAINS = [
    "localhost","127.0.0.1","0.0.0.0","::1",
    "169.254.169.254",
    "metadata.google.internal",
    "10.0.0.0","172.16.0.0","192.168.0.0",
]

BLOCKED_PATTERNS = [
    r"169\.254\.\d+\.\d+",
    r"^10\.\d+\.\d+\.\d+$",
    r"^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$",
    r"^192\.168\.\d+\.\d+$",
    r"^127\.\d+\.\d+\.\d+$",
]

def is_private_or_blocked(value: str) -> bool:
    v = value.lower().strip()
    if any(b in v for b in BLOCKED_DOMAINS):
        return True
    if any(re.match(p, v) for p in BLOCKED_PATTERNS):
        return True
    try:
        ip = ipaddress.ip_address(v)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        pass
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
        return False, "Domain resolves to a private/reserved address — SSRF protection"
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
        return False, "URL points to a private/reserved address — SSRF protection"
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
    if is_private_or_blocked(ip):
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

"""DNS enumeration.

Queries the system resolver first (UDP/TCP 53). Many corporate, campus and cloud
networks block outbound port 53, so if those queries time out we fall back to
DNS-over-HTTPS (Cloudflare, then Google). Timeouts are reported as errors
instead of being mistaken for "no records".
"""
import time

import dns.exception
import dns.resolver
import requests

from config import RATE_LIMIT_DELAY, REQUEST_TIMEOUT

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
DOH_ENDPOINTS = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"]
TYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}


class _Timeout(Exception):
    pass


def query_do53(domain: str, record_type: str, lifetime: float = 4.0) -> list:
    resolver = dns.resolver.Resolver()
    resolver.timeout = resolver.lifetime = lifetime
    try:
        return [str(r) for r in resolver.resolve(domain, record_type)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        raise _Timeout()


def query_doh(domain: str, record_type: str) -> list:
    last = None
    for url in DOH_ENDPOINTS:
        try:
            r = requests.get(url, params={"name": domain, "type": record_type},
                             headers={"accept": "application/dns-json"}, timeout=REQUEST_TIMEOUT)
            r.raise_for_status()
            code = TYPE_CODES[record_type]
            return [a["data"] for a in r.json().get("Answer", []) if a.get("type") == code]
        except Exception as e:  # try the next provider
            last = e
    raise RuntimeError(f"DNS-over-HTTPS failed: {last}")


def query(domain: str, record_type: str) -> list:
    """Backwards-compatible helper: never raises."""
    try:
        return query_do53(domain, record_type)
    except Exception:
        try:
            return query_doh(domain, record_type)
        except Exception:
            return []


def run(domain: str) -> dict:
    result = {"module": "dns", "domain": domain, "status": "success", "data": {}}
    use_doh = False
    try:
        for record_type in RECORD_TYPES:
            records = None
            if not use_doh:
                try:
                    records = query_do53(domain, record_type)
                except _Timeout:
                    use_doh = True  # port 53 looks blocked; stop waiting on it
            if use_doh:
                records = query_doh(domain, record_type)
            if records:
                result["data"][record_type] = records
            time.sleep(RATE_LIMIT_DELAY)
    except Exception as e:
        result["status"] = "error"
        result["error"] = f"DNS lookups failed: {e}"
        return result
    if use_doh:
        result["resolver"] = "dns-over-https"
    if not result["data"]:
        result["status"] = "no_records"
    return result

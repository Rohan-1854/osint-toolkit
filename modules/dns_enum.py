import dns.resolver
import dns.exception
import time
from config import REQUEST_TIMEOUT, RATE_LIMIT_DELAY

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

def query(domain: str, record_type: str) -> list:
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = REQUEST_TIMEOUT
        resolver.lifetime = REQUEST_TIMEOUT
        answers = resolver.resolve(domain, record_type)
        return [str(r) for r in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
        return []
    except Exception:
        return []

def run(domain: str) -> dict:
    result = {
        "module": "dns",
        "domain": domain,
        "status": "success",
        "data": {}
    }
    for record_type in RECORD_TYPES:
        records = query(domain, record_type)
        if records:
            result["data"][record_type] = records
        time.sleep(RATE_LIMIT_DELAY)
    if not result["data"]:
        result["status"] = "no_records"
    return result

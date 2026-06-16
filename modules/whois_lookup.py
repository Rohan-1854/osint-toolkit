import whois
import time
from config import REQUEST_TIMEOUT, RATE_LIMIT_DELAY

def run(domain: str) -> dict:
    result = {
        "module": "whois",
        "domain": domain,
        "status": "success",
        "data": {}
    }
    try:
        w = whois.whois(domain)
        result["data"] = {
            "registrar":       w.registrar,
            "creation_date":   str(w.creation_date[0]) if isinstance(w.creation_date, list) else str(w.creation_date),
            "expiration_date": str(w.expiration_date[0]) if isinstance(w.expiration_date, list) else str(w.expiration_date),
            "updated_date":    str(w.updated_date[0]) if isinstance(w.updated_date, list) else str(w.updated_date),
            "name_servers":    list(set([ns.lower() for ns in w.name_servers])) if w.name_servers else [],
            "org":             w.org,
            "country":         w.country,
            "emails":          w.emails if isinstance(w.emails, list) else ([w.emails] if w.emails else []),
            "status":          w.status if isinstance(w.status, list) else ([w.status] if w.status else []),
        }
    except Exception as e:
        result["status"] = "error"
        result["error"] = str(e)
    time.sleep(RATE_LIMIT_DELAY)
    return result

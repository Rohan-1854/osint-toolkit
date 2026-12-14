from utils.net import safe_get
import requests
import re
import time
from config import REQUEST_TIMEOUT, RATE_LIMIT_DELAY

EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")

def scrape_homepage(domain: str) -> list:
    found = []
    for scheme in ["https", "http"]:
        try:
            url = f"{scheme}://{domain}"
            headers = {"User-Agent": "Mozilla/5.0 (compatible; OSINTBot/1.0)"}
            resp = safe_get(url, timeout=REQUEST_TIMEOUT, headers=headers)
            emails = EMAIL_REGEX.findall(resp.text)
            for e in emails:
                e = e.lower()
                if e not in found:
                    found.append(e)
            break
        except Exception:
            continue
    return found

def filter_relevant(emails: list, domain: str) -> dict:
    on_domain  = [e for e in emails if domain in e]
    off_domain = [e for e in emails if domain not in e]
    return {"on_domain": on_domain, "off_domain": off_domain}

def run(domain: str) -> dict:
    result = {
        "module": "emails",
        "domain": domain,
        "status": "success",
        "data": {
            "on_domain":  [],
            "off_domain": [],
            "total":      0
        }
    }
    try:
        raw = scrape_homepage(domain)
        filtered = filter_relevant(raw, domain)
        result["data"]["on_domain"]  = filtered["on_domain"]
        result["data"]["off_domain"] = filtered["off_domain"]
        result["data"]["total"]      = len(raw)
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    time.sleep(RATE_LIMIT_DELAY)
    return result

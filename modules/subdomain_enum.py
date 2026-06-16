import requests
import dns.resolver
import dns.exception
import time
from config import REQUEST_TIMEOUT, RATE_LIMIT_DELAY, SUBDOMAIN_WORDLIST

def crtsh_lookup(domain: str) -> list:
    found = []
    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        resp = requests.get(url, timeout=REQUEST_TIMEOUT)
        if resp.status_code == 200:
            data = resp.json()
            for entry in data:
                name = entry.get("name_value", "")
                for sub in name.splitlines():
                    sub = sub.strip().lower().lstrip("*.")
                    if sub.endswith(domain) and sub not in found:
                        found.append(sub)
    except Exception:
        pass
    return found

def resolve_subdomain(subdomain: str) -> str | None:
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 3
        answers = resolver.resolve(subdomain, "A")
        return str(answers[0])
    except Exception:
        return None

def brute_force(domain: str) -> list:
    found = []
    for word in SUBDOMAIN_WORDLIST:
        subdomain = f"{word}.{domain}"
        ip = resolve_subdomain(subdomain)
        if ip:
            found.append({"subdomain": subdomain, "ip": ip})
        time.sleep(0.1)
    return found

def run(domain: str) -> dict:
    result = {
        "module": "subdomains",
        "domain": domain,
        "status": "success",
        "data": {
            "crtsh": [],
            "brute_force": [],
            "total_unique": 0
        }
    }
    crt_subs = crtsh_lookup(domain)
    result["data"]["crtsh"] = crt_subs
    time.sleep(RATE_LIMIT_DELAY)

    bf_results = brute_force(domain)
    result["data"]["brute_force"] = bf_results

    all_subs = set(crt_subs)
    for r in bf_results:
        all_subs.add(r["subdomain"])
    result["data"]["total_unique"] = len(all_subs)

    return result

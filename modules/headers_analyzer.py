import requests
from config import REQUEST_TIMEOUT

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "desc": "Enforces HTTPS connections",
        "severity": "high"
    },
    "Content-Security-Policy": {
        "desc": "Prevents XSS and injection attacks",
        "severity": "high"
    },
    "X-Frame-Options": {
        "desc": "Prevents clickjacking attacks",
        "severity": "medium"
    },
    "X-Content-Type-Options": {
        "desc": "Prevents MIME type sniffing",
        "severity": "medium"
    },
    "Referrer-Policy": {
        "desc": "Controls referrer information",
        "severity": "low"
    },
    "Permissions-Policy": {
        "desc": "Controls browser feature access",
        "severity": "low"
    },
    "X-XSS-Protection": {
        "desc": "Legacy XSS filter (deprecated but checked)",
        "severity": "low"
    }
}

def grade(score: int, total: int) -> str:
    pct = score / total
    if pct >= 0.9: return "A+"
    if pct >= 0.8: return "A"
    if pct >= 0.7: return "B"
    if pct >= 0.5: return "C"
    if pct >= 0.3: return "D"
    return "F"

def run(domain: str) -> dict:
    result = {
        "module": "headers",
        "domain": domain,
        "status": "success",
        "data": {
            "present":  {},
            "missing":  [],
            "grade":    "F",
            "score":    0,
            "all_headers": {},
            "warnings": []
        }
    }
    try:
        resp = requests.get(f"https://{domain}", timeout=REQUEST_TIMEOUT,
                            headers={"User-Agent": "Mozilla/5.0"}, allow_redirects=True)
        headers = {k.lower(): v for k, v in resp.headers.items()}
        result["data"]["all_headers"] = dict(resp.headers)
        score = 0
        for header, info in SECURITY_HEADERS.items():
            if header.lower() in headers:
                result["data"]["present"][header] = headers[header.lower()]
                score += 1
            else:
                result["data"]["missing"].append({
                    "header":   header,
                    "desc":     info["desc"],
                    "severity": info["severity"]
                })
                if info["severity"] == "high":
                    result["data"]["warnings"].append(f"Missing critical header: {header}")
        result["data"]["score"] = score
        result["data"]["grade"] = grade(score, len(SECURITY_HEADERS))
        server = resp.headers.get("Server", "")
        if server:
            result["data"]["warnings"].append(f"Server header reveals: {server}")
        x_powered = resp.headers.get("X-Powered-By", "")
        if x_powered:
            result["data"]["warnings"].append(f"X-Powered-By reveals: {x_powered}")
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    return result

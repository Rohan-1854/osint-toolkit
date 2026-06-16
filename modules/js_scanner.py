import requests
import re
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from config import REQUEST_TIMEOUT, RATE_LIMIT_DELAY
import time

SECRET_PATTERNS = {
    "AWS Access Key":       r"AKIA[0-9A-Z]{16}",
    "AWS Secret Key":       r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]",
    "Google API Key":       r"AIza[0-9A-Za-z\-_]{35}",
    "GitHub Token":         r"ghp_[0-9a-zA-Z]{36}",
    "Stripe Live Key":      r"sk_live_[0-9a-zA-Z]{24}",
    "Stripe Test Key":      r"sk_test_[0-9a-zA-Z]{24}",
    "Private Key":          r"-----BEGIN (RSA |EC )?PRIVATE KEY-----",
    "JWT Token":            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}",
    "Generic API Key":      r"(?i)(api_key|apikey|api-key)\s*[=:]\s*['\"][0-9a-zA-Z]{16,}['\"]",
    "Generic Password":     r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"][^'\"]{6,}['\"]",
    "Bearer Token":         r"(?i)bearer\s+[a-zA-Z0-9\-_\.=]{20,}",
    "Slack Token":          r"xox[baprs]-[0-9a-zA-Z]{10,}",
    "Telegram Bot Token":   r"[0-9]{8,10}:[a-zA-Z0-9_-]{35}",
    "Firebase URL":         r"https://[a-z0-9-]+\.firebaseio\.com",
    "Heroku API Key":       r"(?i)heroku.{0,20}['\"][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]",
}

def get_js_files(domain: str) -> list:
    js_files = []
    try:
        resp = requests.get(f"https://{domain}", timeout=REQUEST_TIMEOUT,
                            headers={"User-Agent": "Mozilla/5.0"})
        soup = BeautifulSoup(resp.text, "html.parser")
        for tag in soup.find_all("script", src=True):
            src = tag["src"]
            full = urljoin(f"https://{domain}", src)
            if domain in full or full.startswith("/"):
                js_files.append(full)
    except Exception:
        pass
    return js_files[:15]

def scan_content(content: str, source: str) -> list:
    findings = []
    for name, pattern in SECRET_PATTERNS.items():
        matches = re.findall(pattern, content)
        for match in matches:
            val = match if isinstance(match, str) else match[0]
            findings.append({
                "type":     name,
                "match":    val[:80] + "..." if len(val) > 80 else val,
                "source":   source,
                "severity": "critical" if any(k in name for k in ["Private", "AWS", "Stripe Live"]) else "high"
            })
    return findings

def run(domain: str) -> dict:
    result = {
        "module": "js_scanner",
        "domain": domain,
        "status": "success",
        "data": {
            "js_files_found": 0,
            "js_files_scanned": 0,
            "findings": [],
            "scanned_urls": []
        }
    }
    try:
        js_files = get_js_files(domain)
        result["data"]["js_files_found"] = len(js_files)
        for url in js_files:
            try:
                resp = requests.get(url, timeout=REQUEST_TIMEOUT)
                findings = scan_content(resp.text, url)
                result["data"]["findings"].extend(findings)
                result["data"]["scanned_urls"].append(url)
                result["data"]["js_files_scanned"] += 1
                time.sleep(RATE_LIMIT_DELAY)
            except Exception:
                continue
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    return result

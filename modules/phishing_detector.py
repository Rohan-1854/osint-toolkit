import re
import requests
import tldextract
from urllib.parse import urlparse
from config import REQUEST_TIMEOUT

SUSPICIOUS_KEYWORDS = ["login","signin","verify","account","secure","update","banking","paypal","amazon","apple","google","microsoft","netflix","password","credential","confirm","wallet","crypto","ebay","wellsfargo","chase","citibank","support","helpdesk","suspended","urgent","alert","validate"]
TRUSTED_TLDS = ["com","org","net","gov","edu","io","co"]
SUSPICIOUS_TLDS = ["xyz","top","gq","ml","cf","ga","tk","pw","club","online","site","info","biz"]
URL_SHORTENERS = ["bit.ly","tinyurl.com","goo.gl","t.co","ow.ly","short.io","rebrand.ly","tiny.cc"]

def extract_features(url: str) -> dict:
    if not url.startswith("http"): url = "https://" + url
    parsed = urlparse(url)
    ext    = tldextract.extract(url)
    domain = parsed.netloc.lower()
    path   = parsed.path.lower()
    full   = url.lower()
    features = {
        "url":              url,
        "domain":           domain,
        "tld":              ext.suffix,
        "subdomain_count":  len(ext.subdomain.split(".")) if ext.subdomain else 0,
        "url_length":       len(url),
        "has_ip":           bool(re.match(r"\d+\.\d+\.\d+\.\d+", domain)),
        "has_at_symbol":    "@" in url,
        "hyphen_count":     domain.count("-"),
        "dot_count":        domain.count("."),
        "is_shortener":     any(s in domain for s in URL_SHORTENERS),
        "suspicious_keywords": [kw for kw in SUSPICIOUS_KEYWORDS if kw in full],
        "suspicious_tld":   ext.suffix in SUSPICIOUS_TLDS,
        "https":            parsed.scheme == "https",
        "path_depth":       len([p for p in path.split("/") if p]),
        "has_double_slash": "//" in path,
        "digits_in_domain": sum(c.isdigit() for c in ext.domain),
    }
    return features

def score_url(features: dict) -> tuple[int, list]:
    score = 0
    reasons = []
    if features["has_ip"]:                      score += 30; reasons.append("Uses IP address instead of domain name")
    if features["has_at_symbol"]:               score += 25; reasons.append("Contains @ symbol — browser ignores everything before it")
    if features["url_length"] > 100:            score += 15; reasons.append(f"Unusually long URL ({features['url_length']} chars)")
    if features["hyphen_count"] > 2:            score += 15; reasons.append(f"Too many hyphens ({features['hyphen_count']}) — common in typosquatting")
    if features["subdomain_count"] > 2:         score += 20; reasons.append(f"Deep subdomain structure ({features['subdomain_count']} levels)")
    if features["suspicious_tld"]:              score += 20; reasons.append(f"Suspicious TLD: .{features['tld']}")
    if features["is_shortener"]:                score += 20; reasons.append("URL shortener hides real destination")
    if len(features["suspicious_keywords"]) > 1: score += 15 * len(features["suspicious_keywords"][:3]); reasons.append(f"Suspicious keywords: {', '.join(features['suspicious_keywords'][:5])}")
    if not features["https"]:                   score += 15; reasons.append("No HTTPS — connection is unencrypted")
    if features["has_double_slash"]:            score += 10; reasons.append("Double slash in path — possible redirect trick")
    if features["digits_in_domain"] > 2:        score += 10; reasons.append("Many digits in domain name")
    return min(score, 100), reasons

def run(url: str) -> dict:
    result = {
        "module": "phishing_detector",
        "url":    url,
        "status": "success",
        "data": {}
    }
    try:
        features = extract_features(url)
        score, reasons = score_url(features)
        if score >= 70:   verdict, severity = "LIKELY PHISHING",  "critical"
        elif score >= 40: verdict, severity = "SUSPICIOUS",       "warning"
        elif score >= 20: verdict, severity = "POSSIBLY UNSAFE",  "low"
        else:             verdict, severity = "LIKELY SAFE",      "safe"
        result["data"] = {
            "score":    score,
            "verdict":  verdict,
            "severity": severity,
            "reasons":  reasons,
            "features": features,
        }
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    return result

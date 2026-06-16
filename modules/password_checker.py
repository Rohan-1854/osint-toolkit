import hashlib
import requests
import re
from config import REQUEST_TIMEOUT

try:
    from zxcvbn import zxcvbn
    ZXCVBN_AVAILABLE = True
except ImportError:
    ZXCVBN_AVAILABLE = False

def hibp_check(password: str) -> dict:
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": "OSINTToolkit"}
        )
        for line in resp.text.splitlines():
            h, count = line.split(":")
            if h == suffix:
                return {"breached": True, "count": int(count)}
        return {"breached": False, "count": 0}
    except Exception as e:
        return {"breached": None, "error": str(e)}

def run(password: str) -> dict:
    result = {
        "module": "password",
        "status": "success",
        "data": {
            "length":       len(password),
            "strength":     {},
            "breach":       {},
            "patterns":     [],
            "verdict":      "",
            "suggestions":  []
        }
    }
    try:
        if ZXCVBN_AVAILABLE:
            z = zxcvbn(password)
            score = z["score"]
            labels = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]
            colors = ["red", "red", "yellow", "green", "green"]
            crack_times = z["crack_times_display"]
            result["data"]["strength"] = {
                "score":         score,
                "label":         labels[score],
                "color":         colors[score],
                "crack_online":  crack_times["online_throttling_100_per_hour"],
                "crack_offline": crack_times["offline_slow_hashing_1e4_per_second"],
                "feedback":      z["feedback"]
            }
            result["data"]["suggestions"] = z["feedback"].get("suggestions", [])
        else:
            has_upper  = bool(re.search(r"[A-Z]", password))
            has_lower  = bool(re.search(r"[a-z]", password))
            has_digit  = bool(re.search(r"\d", password))
            has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))
            score = sum([has_upper, has_lower, has_digit, has_symbol, len(password) >= 12])
            labels = ["Very Weak","Weak","Fair","Strong","Very Strong","Very Strong"]
            result["data"]["strength"] = {
                "score": score,
                "label": labels[min(score, 5)]
            }
        patterns = []
        if re.search(r"(012|123|234|345|456|567|678|789|890)", password):
            patterns.append("Sequential numbers detected")
        if re.search(r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm)", password.lower()):
            patterns.append("Sequential letters detected")
        if re.search(r"(.)\1{2,}", password):
            patterns.append("Repeated characters detected")
        if re.search(r"(password|pass|admin|login|user|qwerty|letmein)", password.lower()):
            patterns.append("Common password word detected")
        result["data"]["patterns"] = patterns
        result["data"]["breach"]   = hibp_check(password)
        breached = result["data"]["breach"].get("breached")
        strength_score = result["data"]["strength"].get("score", 0)
        if breached:
            result["data"]["verdict"] = "COMPROMISED"
        elif strength_score <= 1:
            result["data"]["verdict"] = "WEAK"
        elif strength_score <= 2:
            result["data"]["verdict"] = "FAIR"
        elif strength_score >= 3:
            result["data"]["verdict"] = "STRONG"
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    return result

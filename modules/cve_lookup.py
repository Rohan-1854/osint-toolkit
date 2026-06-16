import requests
from config import REQUEST_TIMEOUT

def run(keyword: str, limit: int = 10) -> dict:
    result = {
        "module":  "cve_lookup",
        "keyword": keyword,
        "status":  "success",
        "data": {
            "cves":        [],
            "total_found": 0,
            "critical":    0,
            "high":        0,
            "medium":      0,
            "low":         0
        }
    }
    try:
        url  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {"keywordSearch": keyword, "resultsPerPage": limit}
        resp = requests.get(url, params=params, timeout=REQUEST_TIMEOUT)
        data = resp.json()
        result["data"]["total_found"] = data.get("totalResults", 0)
        for item in data.get("vulnerabilities", []):
            cve   = item["cve"]
            cve_id = cve["id"]
            desc  = cve["descriptions"][0]["value"] if cve.get("descriptions") else "N/A"
            metrics = cve.get("metrics", {})
            score, severity = None, "N/A"
            if "cvssMetricV31" in metrics:
                m        = metrics["cvssMetricV31"][0]["cvssData"]
                score    = m.get("baseScore")
                severity = m.get("baseSeverity", "N/A")
            elif "cvssMetricV2" in metrics:
                m        = metrics["cvssMetricV2"][0]["cvssData"]
                score    = m.get("baseScore")
                severity = "N/A"
            result["data"]["cves"].append({
                "id":          cve_id,
                "description": desc[:200] + "..." if len(desc) > 200 else desc,
                "score":       score,
                "severity":    severity,
                "published":   cve.get("published", "")[:10],
                "url":         f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            })
            s = (severity or "").upper()
            if s == "CRITICAL": result["data"]["critical"] += 1
            elif s == "HIGH":   result["data"]["high"]     += 1
            elif s == "MEDIUM": result["data"]["medium"]   += 1
            elif s == "LOW":    result["data"]["low"]      += 1
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    return result

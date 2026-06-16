import requests
from config import REQUEST_TIMEOUT

def run(ip: str) -> dict:
    result = {
        "module": "ip_geo",
        "ip":     ip,
        "status": "success",
        "data":   {}
    }
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,proxy,hosting,query",
            timeout=REQUEST_TIMEOUT
        )
        data = resp.json()
        if data.get("status") == "success":
            result["data"] = {
                "ip":         data.get("query"),
                "country":    data.get("country"),
                "country_code": data.get("countryCode"),
                "region":     data.get("regionName"),
                "city":       data.get("city"),
                "zip":        data.get("zip"),
                "latitude":   data.get("lat"),
                "longitude":  data.get("lon"),
                "timezone":   data.get("timezone"),
                "isp":        data.get("isp"),
                "org":        data.get("org"),
                "asn":        data.get("as"),
                "is_proxy":   data.get("proxy"),
                "is_hosting": data.get("hosting"),
                "maps_url":   f"https://maps.google.com/?q={data.get('lat')},{data.get('lon')}"
            }
            warnings = []
            if data.get("proxy"):
                warnings.append("IP is a known proxy/VPN")
            if data.get("hosting"):
                warnings.append("IP belongs to a hosting/datacenter provider")
            result["data"]["warnings"] = warnings
        else:
            result["status"] = "error"
            result["error"]  = data.get("message", "Unknown error")
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    return result

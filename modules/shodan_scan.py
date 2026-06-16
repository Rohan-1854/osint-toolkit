import shodan
import time
from config import SHODAN_API_KEY, RATE_LIMIT_DELAY

def run(ip_list: list) -> dict:
    result = {
        "module": "shodan",
        "status": "success",
        "data": {}
    }
    if not SHODAN_API_KEY or SHODAN_API_KEY == "your_key_here":
        result["status"] = "skipped"
        result["reason"] = "No Shodan API key configured in .env"
        return result

    api = shodan.Shodan(SHODAN_API_KEY)
    for ip in ip_list:
        try:
            host = api.host(ip)
            result["data"][ip] = {
                "org":          host.get("org", "unknown"),
                "country":      host.get("country_name", "unknown"),
                "city":         host.get("city", "unknown"),
                "os":           host.get("os", "unknown"),
                "open_ports":   [s["port"] for s in host.get("data", [])],
                "services":     [
                    {
                        "port":    s["port"],
                        "product": s.get("product", ""),
                        "version": s.get("version", ""),
                        "banner":  s.get("data", "")[:100]
                    }
                    for s in host.get("data", [])
                ],
                "vulns": list(host.get("vulns", {}).keys()),
            }
        except shodan.APIError as e:
            result["data"][ip] = {"error": str(e)}
        time.sleep(RATE_LIMIT_DELAY)

    return result

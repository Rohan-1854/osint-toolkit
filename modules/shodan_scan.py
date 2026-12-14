import socket
import time

import shodan

from config import RATE_LIMIT_DELAY, SHODAN_API_KEY


def resolve_ips(domain: str) -> list:
    try:
        return sorted(set(socket.gethostbyname_ex(domain)[2]))[:5]
    except OSError:
        return []


def run(target, api_key: str | None = None) -> dict:
    """Look up a domain (resolved to its IPs) or a list of IPs on Shodan.

    api_key: the user's own key (from Settings); falls back to SHODAN_API_KEY.
    """
    key = (api_key or SHODAN_API_KEY or "").strip()
    result = {"module": "shodan", "status": "success", "data": {}}
    if not key or key == "your_key_here":
        result["status"] = "skipped"
        result["reason"] = "No Shodan API key. Add one in Settings to include Shodan host intel."
        return result

    ip_list = resolve_ips(target) if isinstance(target, str) else list(target)
    if not ip_list:
        result["status"] = "skipped"
        result["reason"] = "Domain has no A records to look up."
        return result

    api = shodan.Shodan(key)
    for ip in ip_list:
        try:
            host = api.host(ip)
            result["data"][ip] = {
                "org":        host.get("org", "unknown"),
                "country":    host.get("country_name", "unknown"),
                "city":       host.get("city", "unknown"),
                "os":         host.get("os", "unknown"),
                "open_ports": [s["port"] for s in host.get("data", [])],
                "services": [
                    {"port": s["port"], "product": s.get("product", ""),
                     "version": s.get("version", ""), "banner": s.get("data", "")[:100]}
                    for s in host.get("data", [])
                ],
                "vulns": list(host.get("vulns", {}) or []),
            }
        except shodan.APIError as e:
            result["data"][ip] = {"error": str(e)}
        time.sleep(RATE_LIMIT_DELAY)
    return result

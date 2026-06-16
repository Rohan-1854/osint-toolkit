import socket
import concurrent.futures
import time

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB", 5900: "VNC",
    1433: "MSSQL", 11211: "Memcached"
}

RISKY_PORTS = [21, 23, 445, 3389, 5900, 11211, 27017, 6379]

def scan_port(host: str, port: int, timeout: float = 1.0) -> dict | None:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            banner  = ""
            try:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = sock.recv(256).decode(errors="replace").strip()[:100]
            except Exception:
                pass
            sock.close()
            return {
                "port":    port,
                "service": service,
                "banner":  banner,
                "risky":   port in RISKY_PORTS
            }
        sock.close()
    except Exception:
        pass
    return None

def run(host: str, ports: list = None) -> dict:
    result = {
        "module": "port_scanner",
        "host":   host,
        "status": "success",
        "data": {
            "open_ports":  [],
            "risky_ports": [],
            "total_open":  0,
            "warnings":    []
        }
    }
    try:
        ip = socket.gethostbyname(host)
        result["data"]["resolved_ip"] = ip
        scan_ports = ports or list(COMMON_PORTS.keys())
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(scan_port, ip, p): p for p in scan_ports}
            for future in concurrent.futures.as_completed(futures):
                res = future.result()
                if res:
                    result["data"]["open_ports"].append(res)
                    if res["risky"]:
                        result["data"]["risky_ports"].append(res["port"])
                        result["data"]["warnings"].append(
                            f"Risky port open: {res['port']} ({res['service']})"
                        )
        result["data"]["open_ports"].sort(key=lambda x: x["port"])
        result["data"]["total_open"] = len(result["data"]["open_ports"])
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    return result

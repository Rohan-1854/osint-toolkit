import ssl
import socket
import datetime

import certifi
from config import REQUEST_TIMEOUT

def run(domain: str) -> dict:
    result = {
        "module": "ssl",
        "domain": domain,
        "status": "success",
        "data": {
            "valid": False,
            "issuer": {},
            "subject": {},
            "expires": "",
            "days_left": 0,
            "version": "",
            "warnings": []
        }
    }
    try:
        # certifi's bundle: consistent trust store on Windows, slim Docker images and macOS.
        ctx = ssl.create_default_context(cafile=certifi.where())
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(REQUEST_TIMEOUT)
            s.connect((domain, 443))
            cert = s.getpeercert()
            result["data"]["valid"] = True
            result["data"]["version"] = s.version()
            subject = dict(x[0] for x in cert["subject"])
            issuer  = dict(x[0] for x in cert["issuer"])
            result["data"]["subject"] = subject
            result["data"]["issuer"]  = issuer
            expire_str = cert["notAfter"]
            expire_dt  = datetime.datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z")
            days_left  = (expire_dt - datetime.datetime.utcnow()).days
            result["data"]["expires"]   = expire_dt.strftime("%Y-%m-%d")
            result["data"]["days_left"] = days_left
            if days_left < 30:
                result["data"]["warnings"].append(f"Certificate expires in {days_left} days!")
            if s.version() in ["TLSv1", "TLSv1.1"]:
                result["data"]["warnings"].append(f"Outdated TLS version: {s.version()}")
            san = cert.get("subjectAltName", [])
            result["data"]["san"] = [v for _, v in san]
    except ssl.SSLCertVerificationError as e:
        result["data"]["warnings"].append(f"Certificate verification failed: {e}")
        result["status"] = "error"
        result["error"]  = str(e)
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    return result

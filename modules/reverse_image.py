import imagehash
from PIL import Image
import requests
import hashlib
from pathlib import Path
from config import REQUEST_TIMEOUT

KNOWN_STOCK_HASHES = []

def file_hash(image_path: str) -> dict:
    with open(image_path, "rb") as f:
        data = f.read()
    return {
        "md5":    hashlib.md5(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest()
    }

def perceptual_hashes(image_path: str) -> dict:
    img = Image.open(image_path)
    return {
        "phash": str(imagehash.phash(img)),
        "dhash": str(imagehash.dhash(img)),
        "ahash": str(imagehash.average_hash(img)),
    }

def virustotal_check(sha256: str, vt_key: str = "") -> dict:
    if not vt_key:
        return {"status": "skipped", "reason": "No VirusTotal API key"}
    headers = {"x-apikey": vt_key}
    url     = f"https://www.virustotal.com/api/v3/files/{sha256}"
    try:
        resp = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
        if resp.status_code == 200:
            data  = resp.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            return {
                "status":    "found",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless":  stats.get("harmless", 0),
                "total":     sum(stats.values())
            }
        elif resp.status_code == 404:
            return {"status": "not_found", "reason": "File not in VirusTotal database"}
    except Exception as e:
        return {"status": "error", "reason": str(e)}
    return {"status": "unknown"}

def run(image_path: str, vt_key: str = "") -> dict:
    result = {
        "module": "reverse_image",
        "file":   image_path,
        "status": "success",
        "data": {
            "file_info":        {},
            "hashes":           {},
            "perceptual_hashes": {},
            "virustotal":       {},
            "search_links":     {},
            "warnings":         []
        }
    }
    try:
        path = Path(image_path)
        img  = Image.open(image_path)
        result["data"]["file_info"] = {
            "filename":  path.name,
            "format":    img.format,
            "size":      f"{img.width}x{img.height}",
            "file_size": f"{path.stat().st_size // 1024} KB"
        }
        result["data"]["hashes"]            = file_hash(image_path)
        result["data"]["perceptual_hashes"] = perceptual_hashes(image_path)
        sha256 = result["data"]["hashes"]["sha256"]
        result["data"]["virustotal"] = virustotal_check(sha256, vt_key)
        result["data"]["search_links"] = {
            "google_lens":  f"https://lens.google.com/uploadbyurl?url=",
            "tineye":       f"https://tineye.com/search/",
            "yandex":       f"https://yandex.com/images/search?rpt=imageview",
            "note":         "Upload image manually to these services for reverse search"
        }
        if result["data"]["virustotal"].get("malicious", 0) > 0:
            result["data"]["warnings"].append(
                f"VirusTotal: {result['data']['virustotal']['malicious']} engines flagged this file as malicious!"
            )
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    return result

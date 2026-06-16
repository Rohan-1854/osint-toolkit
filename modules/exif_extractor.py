import piexif
import json
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS
from pathlib import Path
import time

def get_gps(exif_data: dict) -> dict | None:
    gps_raw = exif_data.get("GPSInfo")
    if not gps_raw:
        return None
    gps = {}
    for key, val in gps_raw.items():
        name = GPSTAGS.get(key, key)
        gps[name] = val
    def to_decimal(vals, ref):
        d, m, s = vals
        dd = d + m / 60 + s / 3600
        if ref in ["S", "W"]:
            dd = -dd
        return round(dd, 7)
    try:
        lat = to_decimal(gps["GPSLatitude"], gps["GPSLatitudeRef"])
        lng = to_decimal(gps["GPSLongitude"], gps["GPSLongitudeRef"])
        return {
            "latitude":  lat,
            "longitude": lng,
            "maps_url":  f"https://maps.google.com/?q={lat},{lng}"
        }
    except Exception:
        return None

def run(image_path: str) -> dict:
    result = {
        "module": "exif",
        "file":   image_path,
        "status": "success",
        "data": {
            "basic":      {},
            "exif":       {},
            "gps":        None,
            "software":   None,
            "manipulated": False,
            "warnings":   []
        }
    }
    try:
        img = Image.open(image_path)
        result["data"]["basic"] = {
            "filename": Path(image_path).name,
            "format":   img.format,
            "mode":     img.mode,
            "size":     f"{img.width}x{img.height}px",
            "file_size": f"{Path(image_path).stat().st_size // 1024} KB"
        }
        raw_exif = img._getexif()
        if not raw_exif:
            result["data"]["warnings"].append("No EXIF data found in this image")
            return result
        for tag_id, value in raw_exif.items():
            tag = TAGS.get(tag_id, tag_id)
            try:
                if isinstance(value, bytes):
                    value = value.decode(errors="replace")
                result["data"]["exif"][str(tag)] = str(value)
            except Exception:
                pass
        result["data"]["gps"] = get_gps(img._getexif())
        if result["data"]["gps"]:
            result["data"]["warnings"].append("GPS location found — privacy risk!")
        software = result["data"]["exif"].get("Software", "")
        result["data"]["software"] = software
        edit_tools = ["photoshop", "lightroom", "gimp", "affinity", "canva", "snapseed", "facetune"]
        if any(tool in software.lower() for tool in edit_tools):
            result["data"]["manipulated"] = True
            result["data"]["warnings"].append(f"Image edited with: {software}")
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    return result

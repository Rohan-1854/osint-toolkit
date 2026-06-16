import numpy as np
from PIL import Image
from pathlib import Path
import math

def calc_entropy(data: list) -> float:
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    total = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / total
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)

def lsb_analysis(img_array: np.ndarray) -> dict:
    lsb_plane = img_array & 1
    ones  = int(np.sum(lsb_plane))
    total = lsb_plane.size
    ratio = round(ones / total, 4)
    suspicious = abs(ratio - 0.5) < 0.01
    return {
        "ones_ratio":  ratio,
        "suspicious":  suspicious,
        "note": "LSB ratio near 0.5 suggests possible hidden data" if suspicious else "LSB ratio looks normal"
    }

def run(image_path: str) -> dict:
    result = {
        "module": "steganography",
        "file":   image_path,
        "status": "success",
        "data": {
            "entropy":        {},
            "lsb":            {},
            "risk_score":     0,
            "verdict":        "clean",
            "findings":       [],
            "hidden_text":    None
        }
    }
    try:
        img      = Image.open(image_path).convert("RGB")
        arr      = np.array(img)
        flat_r   = arr[:,:,0].flatten().tolist()
        flat_g   = arr[:,:,1].flatten().tolist()
        flat_b   = arr[:,:,2].flatten().tolist()
        flat_all = flat_r + flat_g + flat_b
        result["data"]["entropy"] = {
            "red":     calc_entropy(flat_r),
            "green":   calc_entropy(flat_g),
            "blue":    calc_entropy(flat_b),
            "overall": calc_entropy(flat_all)
        }
        result["data"]["lsb"] = lsb_analysis(arr)
        risk = 0
        overall_entropy = result["data"]["entropy"]["overall"]
        if overall_entropy > 7.9:
            risk += 3
            result["data"]["findings"].append(f"Very high entropy ({overall_entropy}) — suggests compressed/encrypted payload")
        elif overall_entropy > 7.5:
            risk += 1
            result["data"]["findings"].append(f"High entropy ({overall_entropy})")
        if result["data"]["lsb"]["suspicious"]:
            risk += 3
            result["data"]["findings"].append(result["data"]["lsb"]["note"])
        try:
            from stegano import lsb as steg_lsb
            msg = steg_lsb.reveal(image_path)
            if msg:
                result["data"]["hidden_text"] = msg
                result["data"]["findings"].append(f"Hidden text extracted: '{msg[:100]}'")
                risk += 5
        except Exception:
            pass
        result["data"]["risk_score"] = min(risk, 10)
        if risk >= 5:
            result["data"]["verdict"] = "suspicious"
        elif risk >= 3:
            result["data"]["verdict"] = "possibly_hidden"
        else:
            result["data"]["verdict"] = "clean"
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    return result

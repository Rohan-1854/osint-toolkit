import qrcode
import base64
from io import BytesIO
from PIL import Image

def generate(text: str, size: int = 10) -> dict:
    result = {"module": "qr_generate", "status": "success", "data": {}}
    try:
        qr = qrcode.QRCode(version=1, error_correction=qrcode.constants.ERROR_CORRECT_H, box_size=size, border=4)
        qr.add_data(text)
        qr.make(fit=True)
        img = qr.make_image(fill_color="#6366f1", back_color="#060608")
        buf = BytesIO()
        img.save(buf, format="PNG")
        b64 = base64.b64encode(buf.getvalue()).decode()
        result["data"] = {"image_b64": b64, "text": text, "size": f"{img.size[0]}x{img.size[1]}"}
    except Exception as e:
        result["status"] = "error"; result["error"] = str(e)
    return result

def decode(image_path: str) -> dict:
    result = {"module": "qr_decode", "status": "success", "data": {}}
    try:
        from pyzbar.pyzbar import decode as pyz_decode
        img  = Image.open(image_path)
        data = pyz_decode(img)
        if data:
            result["data"]["decoded"] = [{"text": d.data.decode(), "type": d.type} for d in data]
        else:
            result["data"]["decoded"] = []
            result["data"]["note"] = "No QR code detected in image"
    except ImportError:
        result["status"] = "error"
        result["error"] = "pyzbar not installed. Run: pip install pyzbar"
    except Exception as e:
        result["status"] = "error"; result["error"] = str(e)
    return result

from flask import Flask, render_template, request, jsonify, Response, redirect, url_for
from flask_cors import CORS
from flask_jwt_extended import JWTManager, jwt_required, get_jwt, decode_token
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from models import db, bcrypt, User, ScanHistory
from auth import auth_bp, jwt_blocklist
from utils.validator import (validate_domain, validate_url, validate_ip,
                              validate_hash, validate_username_query, validate_text)
import json, os, re, time
from werkzeug.utils import secure_filename
from datetime import timedelta
from modules import (
    whois_lookup, dns_enum, subdomain_enum, email_harvest,
    ssl_analyzer, headers_analyzer, password_checker,
    ip_geolocate, js_scanner, port_scanner, cve_lookup,
    exif_extractor, stego_detector, reverse_image,
    username_osint, phishing_detector, qr_tools, hash_cracker
)

from dotenv import load_dotenv
load_dotenv()
app = Flask(__name__)
app.config["SECRET_KEY"]                     = os.getenv("SECRET_KEY", "dev-secret-key")
app.config["JWT_SECRET_KEY"]                 = os.getenv("JWT_SECRET_KEY", "dev-jwt-key")
app.config["JWT_ACCESS_TOKEN_EXPIRES"]       = timedelta(hours=24)
app.config["SQLALCHEMY_DATABASE_URI"]        = "sqlite:///osint_toolkit.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"]                  = "uploads"
app.config["MAX_CONTENT_LENGTH"]             = 16 * 1024 * 1024

CORS(app)
db.init_app(app)
bcrypt.init_app(app)
jwt = JWTManager(app)
limiter = Limiter(key_func=get_remote_address, app=app,
                  default_limits=["500 per day"], storage_uri="memory://")

@jwt.token_in_blocklist_loader
def check_revoked(jwt_header, jwt_payload):
    return jwt_payload["jti"] in jwt_blocklist

@jwt.unauthorized_loader
def no_token(reason):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Auth required"}), 401
    return redirect(url_for("auth.login_page"))

app.register_blueprint(auth_bp)
os.makedirs("uploads", exist_ok=True)

with app.app_context():
    db.create_all()

ALLOWED_IMG = {"png","jpg","jpeg","gif","bmp","webp"}

def allowed_file(f):
    return "." in f and f.rsplit(".",1)[1].lower() in ALLOWED_IMG

def J(event, data):
    return "event: " + event + "\ndata: " + json.dumps(data) + "\n\n"

def err(msg, code=400):
    return jsonify({"error": msg}), code

def sse_response(generator):
    return Response(generator, mimetype="text/event-stream",
                    headers={"Cache-Control":"no-cache",
                             "X-Accel-Buffering":"no",
                             "Connection":"keep-alive"})

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/test-stream")
def test_stream():
    def gen():
        for i in range(4):
            yield "event: test\ndata: " + json.dumps({"step":i}) + "\n\n"
            time.sleep(0.3)
        yield "event: complete\ndata: {}\n\n"
    return sse_response(gen())

@app.route("/api/osint/scan")
@limiter.limit("100 per hour")
def osint_scan():
    # Resolve everything BEFORE creating generator (avoids app context issues)
    raw_token = request.args.get("token","") or \
                request.headers.get("Authorization","").replace("Bearer ","")
    raw_domain = request.args.get("domain","")
    raw_modules = request.args.get("modules","all")

    # Decode token outside generator
    user_id = None
    token_error = "No token provided"
    if raw_token:
        try:
            decoded = decode_token(raw_token)
            user_id = int(decoded["sub"])
            token_error = None
        except Exception as ex:
            token_error = "Invalid or expired token - please log in again"

    # Validate domain outside generator
    domain_ok, domain = validate_domain(raw_domain) if raw_domain else (False, "No domain")

    # Resolve modules outside generator
    ALL = ["whois","dns","subdomains","emails","ssl","headers","js","ports"]
    modules = raw_modules.split(",")
    if "all" in modules:
        modules = ALL

    # Get API keys outside generator
    api_keys = {"shodan": os.getenv("SHODAN_API_KEY",""), "virustotal":"", "hibp":""}
    if user_id:
        try:
            with app.app_context():
                from models import User
                u = User.query.get(user_id)
                if u and u.api_keys:
                    api_keys = {
                        "shodan":     u.api_keys.get_shodan(),
                        "virustotal": u.api_keys.get_virustotal(),
                        "hibp":       u.api_keys.get_hibp(),
                    }
        except Exception:
            pass

    def gen():
        if token_error:
            yield J("error", {"message": token_error})
            return
        if not domain_ok:
            yield J("error", {"message": domain})
            return

        yield J("start", {"domain": domain, "modules": modules})

        results = {}
        pairs = [
            ("whois",      whois_lookup.run),
            ("dns",        dns_enum.run),
            ("subdomains", subdomain_enum.run),
            ("emails",     email_harvest.run),
            ("ssl",        ssl_analyzer.run),
            ("headers",    headers_analyzer.run),
            ("js",         js_scanner.run),
            ("ports",      port_scanner.run),
        ]

        for name, fn in pairs:
            if name not in modules:
                continue
            yield J("module_start", {"module": name})
            try:
                result = fn(domain)
            except Exception as ex:
                result = {"module": name, "status": "error", "error": str(ex), "data": {}}
            results[name] = result
            yield J("module_done", {"module": name, "data": result})

        findings = sum([
            len(results.get("subdomains",{}).get("data",{}).get("brute_force",[])),
            len(results.get("dns",{}).get("data",{})),
            len(results.get("headers",{}).get("data",{}).get("missing",[])),
            results.get("ports",{}).get("data",{}).get("total_open",0),
            len(results.get("js",{}).get("data",{}).get("findings",[])),
        ])

        scan_id = 0
        try:
            with app.app_context():
                s = ScanHistory(user_id=user_id, target=domain, scan_type="osint",
                                modules=",".join(modules),
                                result_json=json.dumps(results, default=str)[:10000],
                                findings=findings)
                db.session.add(s)
                db.session.commit()
                scan_id = s.id
        except Exception:
            pass

        yield J("complete", {"domain": domain, "scan_id": scan_id, "findings": findings})

    return sse_response(gen())

@app.route("/api/image/upload", methods=["POST"])
@jwt_required()
@limiter.limit("30 per hour")
def image_upload():
    if "file" not in request.files: return err("No file")
    f = request.files["file"]
    if not allowed_file(f.filename): return err("File type not allowed")
    path = os.path.join(app.config["UPLOAD_FOLDER"], secure_filename(f.filename))
    f.save(path)
    tool = request.form.get("tool","exif")
    fns = {"exif":exif_extractor.run,"stego":stego_detector.run,"reverse":reverse_image.run}
    result = fns.get(tool, exif_extractor.run)(path)
    os.remove(path)
    return jsonify(result)

@app.route("/api/password/check", methods=["POST"])
@limiter.limit("60 per hour")
def password_check():
    return jsonify(password_checker.run(request.get_json().get("password","")))

@app.route("/api/ip/geolocate", methods=["POST"])
@jwt_required()
@limiter.limit("60 per hour")
def ip_geo():
    ok, ip = validate_ip(request.get_json().get("ip",""))
    if not ok: return err(ip)
    return jsonify(ip_geolocate.run(ip))

@app.route("/api/ports/scan", methods=["POST"])
@jwt_required()
@limiter.limit("20 per hour")
def port_scan():
    ok, host = validate_domain(request.get_json().get("host",""))
    if not ok: return err(host)
    return jsonify(port_scanner.run(host))

@app.route("/api/cve/lookup", methods=["POST"])
@jwt_required()
@limiter.limit("30 per hour")
def cve_search():
    d = request.get_json()
    ok, kw = validate_text(d.get("keyword",""), max_len=100)
    if not ok: return err(kw)
    return jsonify(cve_lookup.run(kw, int(d.get("limit",10))))

@app.route("/api/username/search", methods=["POST"])
@jwt_required()
@limiter.limit("20 per hour")
def username_search():
    ok, u = validate_username_query(request.get_json().get("username",""))
    if not ok: return err(u)
    return jsonify(username_osint.run(u))

@app.route("/api/phishing/check", methods=["POST"])
@limiter.limit("60 per hour")
def phishing_check():
    ok, url = validate_url(request.get_json().get("url",""))
    if not ok: return err(url)
    return jsonify(phishing_detector.run(url))

@app.route("/api/qr/generate", methods=["POST"])
@jwt_required()
@limiter.limit("30 per hour")
def qr_generate():
    ok, text = validate_text(request.get_json().get("text",""), max_len=2000)
    if not ok: return err(text)
    return jsonify(qr_tools.generate(text))

@app.route("/api/qr/decode", methods=["POST"])
@jwt_required()
@limiter.limit("30 per hour")
def qr_decode():
    if "file" not in request.files: return err("No file")
    f = request.files["file"]
    path = os.path.join(app.config["UPLOAD_FOLDER"], secure_filename(f.filename))
    f.save(path)
    result = qr_tools.decode(path)
    os.remove(path)
    return jsonify(result)

@app.route("/api/hash/crack", methods=["POST"])
@jwt_required()
@limiter.limit("20 per hour")
def hash_crack():
    ok, h = validate_hash(request.get_json().get("hash",""))
    if not ok: return err(h)
    return jsonify(hash_cracker.crack(h))

@app.route("/api/hash/detect", methods=["POST"])
def hash_detect():
    h = request.get_json().get("hash","").strip()
    return jsonify({"hash":h,"type":hash_cracker.detect_type(h)})

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"]         = "DENY"
    response.headers["X-XSS-Protection"]        = "1; mode=block"
    return response

@app.errorhandler(429)
def rate_limit_handler(e):
    return jsonify({"error": "Rate limit exceeded. Please slow down."}), 429

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=False, port=port, threaded=True, use_reloader=False)

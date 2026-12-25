import json
import logging
import os
import re
import tempfile
import time

from flask import Flask, Response, g, jsonify, redirect, render_template, request, stream_with_context, url_for
from flask_jwt_extended import JWTManager
from flask_limiter import Limiter
from PIL import Image, UnidentifiedImageError
from sqlalchemy import text
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

import jobs
from auth import auth_bp, purge_expired_tokens
from config import IS_PRODUCTION, IS_TESTING, load_app_config
from models import ScanHistory, TokenBlocklist, bcrypt, db, upgrade_schema
from modules import (cve_lookup, exif_extractor, hash_cracker, ip_geolocate, password_checker, phishing_detector,
                     port_scanner, qr_tools, reverse_image, stego_detector, username_osint)
from modules.pdf_report import build_pdf
from security import login_required, rate_limit_key, scans_today
from utils.net import UnsafeTargetError, assert_public_host
from utils.validator import (validate_domain, validate_hash, validate_ip, validate_text, validate_url,
                             validate_username_query)

# ── app + config ──────────────────────────────────────────────────────
app = Flask(__name__)
app.config.update(load_app_config())
if os.getenv("APP_ENV") == "testing":
    app.config["TESTING"] = True

logging.basicConfig(level=app.config["LOG_LEVEL"], format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("osint")

if app.config["SENTRY_DSN"]:
    import sentry_sdk
    sentry_sdk.init(dsn=app.config["SENTRY_DSN"], environment=app.config["APP_ENV"],
                    traces_sample_rate=float(os.getenv("SENTRY_TRACES_SAMPLE_RATE", "0.1")), send_default_pii=False)

if app.config["TRUST_PROXY"]:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=app.config["TRUST_PROXY"], x_proto=1, x_host=1)

if app.config["CORS_ORIGINS"]:
    from flask_cors import CORS
    CORS(app, origins=app.config["CORS_ORIGINS"], supports_credentials=True)

db.init_app(app)
bcrypt.init_app(app)
jwt = JWTManager(app)
limiter = Limiter(key_func=rate_limit_key, app=app, default_limits=["2000 per day", "300 per hour"],
                  storage_uri=app.config["REDIS_URL"] or "memory://", strategy="fixed-window",
                  enabled=not IS_TESTING)
if not app.config["REDIS_URL"] and IS_PRODUCTION:
    log.warning("REDIS_URL not set: rate limits are per-process and reset on restart")

app.register_blueprint(auth_bp)

with app.app_context():
    upgrade_schema()
    purge_expired_tokens()
jobs.init_executor(app.config["SCAN_WORKERS"])

ALLOWED_IMG = {"png", "jpg", "jpeg", "gif", "bmp", "webp"}
UPLOAD_DIR = os.path.join(tempfile.gettempdir(), "osint_uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)


# ── JWT callbacks ─────────────────────────────────────────────────────
@jwt.token_in_blocklist_loader
def check_revoked(_header, payload):
    return db.session.query(TokenBlocklist.id).filter_by(jti=payload["jti"]).first() is not None


def _auth_error(message, code):
    if request.path.startswith("/api/"):
        return jsonify({"error": message, "code": code}), 401
    return redirect(url_for("auth.login_page"))


jwt.unauthorized_loader(lambda reason: _auth_error("Sign in required", "auth_required"))
jwt.invalid_token_loader(lambda reason: _auth_error("Invalid session. Please sign in again.", "token_invalid"))
jwt.expired_token_loader(lambda h, p: _auth_error("Session expired", "token_expired"))
jwt.revoked_token_loader(lambda h, p: _auth_error("Session ended. Please sign in again.", "token_revoked"))


# ── helpers ───────────────────────────────────────────────────────────
def err(msg, code=400):
    return jsonify({"error": msg}), code


def body():
    return request.get_json(silent=True) or {}


def sse(event, data):
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"


def user_keys(user):
    k = user.api_keys
    return {"shodan": k.get_shodan(), "virustotal": k.get_virustotal(), "hibp": k.get_hibp()} if k else {}


class UploadError(ValueError):
    pass


def save_upload(storage) -> str:
    """Persist an uploaded image under a random name in a private temp dir; caller must delete it."""
    name = storage.filename or ""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ALLOWED_IMG:
        raise UploadError("File type not allowed. Use PNG, JPG, GIF, BMP or WEBP.")
    fd, path = tempfile.mkstemp(prefix="up_", suffix="." + ext, dir=UPLOAD_DIR)
    with os.fdopen(fd, "wb") as out:
        storage.save(out)
    try:
        with Image.open(path) as im:
            im.verify()  # rejects non-images and truncated files before any module touches them
    except (UnidentifiedImageError, OSError, SyntaxError):
        os.remove(path)
        raise UploadError("That file isn't a valid image.")
    return path


def with_upload(fn):
    if "file" not in request.files:
        return err("No file uploaded")
    try:
        path = save_upload(request.files["file"])
    except UploadError as e:
        return err(str(e))
    try:
        return jsonify(fn(path))
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


# ── pages ─────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html", port_scan=app.config["ENABLE_PORT_SCAN"])


@app.route("/healthz")
def healthz():
    try:
        db.session.execute(text("SELECT 1"))
        return jsonify({"status": "ok"})
    except Exception:
        log.exception("Health check failed")
        return jsonify({"status": "degraded"}), 503


PORT_SCAN_OFF = "Port scanning is turned off on this public site. Run the toolkit locally to use it."


# ── domain scans (background jobs) ────────────────────────────────────
@app.route("/api/osint/scan", methods=["POST"])
@login_required()
@limiter.limit("30 per hour")
def start_scan():
    data = body()
    ok, domain = validate_domain(data.get("domain", ""))
    if not ok:
        return err(domain)
    raw = data.get("modules") or "all"
    requested = raw if isinstance(raw, list) else str(raw).split(",")
    modules = list(jobs.ALL_MODULES) if "all" in requested else [m for m in jobs.ALL_MODULES if m in requested]
    if not app.config["ENABLE_PORT_SCAN"] and "ports" in modules:
        modules.remove("ports")
        if not modules:
            return err(PORT_SCAN_OFF, 403)
    if not modules:
        return err("Choose at least one module")
    limit = app.config["DAILY_SCAN_QUOTA"]
    used = scans_today(g.user.id)
    if limit and used >= limit:
        return err(f"Daily scan quota reached ({limit} scans per 24 hours). Try again later.", 429)

    scan = ScanHistory(user_id=g.user.id, target=domain, scan_type="osint", modules=",".join(modules),
                       status="queued", result_json="{}")
    db.session.add(scan)
    db.session.commit()
    jobs.submit(app, scan.id, domain, modules, user_keys(g.user), sync=app.config.get("SCANS_SYNC", False))
    return jsonify({"scan_id": scan.id, "domain": domain, "modules": modules,
                    "quota": {"scans_today": used + 1, "daily_limit": limit}}), 202


def _own_scan(scan_id):
    scan = db.session.get(ScanHistory, scan_id)
    if not scan or scan.user_id != g.user.id:
        return None
    return scan


@app.route("/api/osint/scan/<int:scan_id>/stream")
@login_required()
def scan_stream(scan_id):
    scan = _own_scan(scan_id)
    if not scan:
        return err("Scan not found", 404)
    modules = scan.modules.split(",")

    @stream_with_context
    def gen():
        sent, started = set(), set()
        last_beat = time.monotonic()
        deadline = time.monotonic() + 15 * 60
        yield sse("start", {"scan_id": scan_id, "domain": scan.target, "modules": modules})
        while time.monotonic() < deadline:
            db.session.expire_all()
            s = db.session.get(ScanHistory, scan_id)
            results = s.results
            for m in modules:
                if m in results and m not in sent:
                    if m not in started:
                        yield sse("module_start", {"module": m})
                    sent.add(m)
                    yield sse("module_done", {"module": m, "data": results[m]})
            if s.current_module and s.current_module not in started and s.current_module not in sent:
                started.add(s.current_module)
                yield sse("module_start", {"module": s.current_module})
            if s.status in ("done", "error"):
                if s.status == "error":
                    yield sse("error", {"message": s.error or "Scan failed"})
                else:
                    yield sse("complete", {"domain": s.target, "scan_id": s.id, "findings": s.findings})
                return
            if time.monotonic() - last_beat > 15:
                last_beat = time.monotonic()
                yield ": keep-alive\n\n"
            db.session.remove()
            time.sleep(0.5)
        yield sse("error", {"message": "Stream timed out; the scan continues and will appear in your history."})

    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/scans")
@app.route("/api/scans/history")
@login_required()
def scan_history():
    page = max(1, request.args.get("page", 1, type=int))
    q = ScanHistory.query.filter_by(user_id=g.user.id).order_by(ScanHistory.created_at.desc())
    rows = q.offset((page - 1) * 25).limit(25).all()
    return jsonify([s.to_dict() for s in rows])


@app.route("/api/scans/<int:scan_id>")
@login_required()
def scan_detail(scan_id):
    scan = _own_scan(scan_id)
    return jsonify(scan.to_dict(with_results=True)) if scan else err("Scan not found", 404)


@app.route("/api/scans/<int:scan_id>", methods=["DELETE"])
@login_required()
def scan_delete(scan_id):
    scan = _own_scan(scan_id)
    if not scan:
        return err("Scan not found", 404)
    if scan.status in ("queued", "running"):
        return err("Wait for the scan to finish before deleting it", 409)
    db.session.delete(scan)
    db.session.commit()
    return jsonify({"message": "Deleted"})


@app.route("/api/scans/<int:scan_id>/report.pdf")
@login_required()
@limiter.limit("60 per hour")
def scan_pdf(scan_id):
    scan = _own_scan(scan_id)
    if not scan:
        return err("Scan not found", 404)
    safe = "".join(c if c.isalnum() or c in ".-" else "_" for c in scan.target)
    return Response(build_pdf(scan), mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="osint_{safe}_{scan.id}.pdf"'})


# ── single tools ──────────────────────────────────────────────────────
@app.route("/api/image/upload", methods=["POST"])
@login_required()
@limiter.limit("30 per hour")
def image_upload():
    tool = request.form.get("tool", "exif")
    keys = user_keys(g.user)
    fns = {"exif": exif_extractor.run, "stego": stego_detector.run,
           "reverse": lambda p: reverse_image.run(p, keys.get("virustotal", ""))}
    return with_upload(fns.get(tool, exif_extractor.run))


@app.route("/api/password/check", methods=["POST"])
@limiter.limit("60 per hour")
def password_check():
    pwd = body().get("password", "")
    if not isinstance(pwd, str) or not pwd or len(pwd) > 256:
        return err("Enter a password up to 256 characters")
    return jsonify(password_checker.run(pwd))


@app.route("/api/ip/geolocate", methods=["POST"])
@login_required()
@limiter.limit("60 per hour")
def ip_geo():
    ok, ip = validate_ip(body().get("ip", ""))
    return jsonify(ip_geolocate.run(ip)) if ok else err(ip)


@app.route("/api/ports/scan", methods=["POST"])
@login_required()
@limiter.limit("20 per hour")
def port_scan():
    if not app.config["ENABLE_PORT_SCAN"]:
        return err(PORT_SCAN_OFF, 403)
    raw = (body().get("host") or "").strip()
    looks_like_ip = bool(re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", raw)) and any(c in raw for c in ".:")
    ok, host = validate_ip(raw) if looks_like_ip else validate_domain(raw)
    if not ok:
        return err(host)
    try:
        ips = assert_public_host(host)
    except UnsafeTargetError as e:
        return err(str(e))
    # Connect to the address we just vetted, so DNS can't be re-pointed between check and scan.
    result = port_scanner.run(ips[0])
    if isinstance(result.get("data"), dict):
        result["data"]["resolved_ip"] = ips[0]
        result["data"]["host"] = host
    return jsonify(result)


@app.route("/api/cve/lookup", methods=["POST"])
@login_required()
@limiter.limit("30 per hour")
def cve_search():
    d = body()
    ok, kw = validate_text(d.get("keyword", ""), max_len=100)
    if not ok:
        return err(kw)
    try:
        limit = max(1, min(int(d.get("limit", 10)), 50))
    except (TypeError, ValueError):
        limit = 10
    return jsonify(cve_lookup.run(kw, limit))


@app.route("/api/username/search", methods=["POST"])
@login_required()
@limiter.limit("20 per hour")
def username_search():
    ok, u = validate_username_query(body().get("username", ""))
    return jsonify(username_osint.run(u)) if ok else err(u)


@app.route("/api/phishing/check", methods=["POST"])
@limiter.limit("60 per hour")
def phishing_check():
    ok, url = validate_url(body().get("url", ""))
    return jsonify(phishing_detector.run(url)) if ok else err(url)


@app.route("/api/qr/generate", methods=["POST"])
@login_required()
@limiter.limit("30 per hour")
def qr_generate():
    ok, t = validate_text(body().get("text", ""), max_len=2000)
    return jsonify(qr_tools.generate(t)) if ok else err(t)


@app.route("/api/qr/decode", methods=["POST"])
@login_required()
@limiter.limit("30 per hour")
def qr_decode():
    return with_upload(qr_tools.decode)


@app.route("/api/hash/crack", methods=["POST"])
@login_required()
@limiter.limit("20 per hour")
def hash_crack():
    ok, h = validate_hash(body().get("hash", ""))
    return jsonify(hash_cracker.crack(h)) if ok else err(h)


@app.route("/api/hash/detect", methods=["POST"])
@limiter.limit("300 per hour")
def hash_detect():
    h = str(body().get("hash", "")).strip()[:256]
    return jsonify({"hash": h, "type": hash_cracker.detect_type(h)})


# ── headers + errors ──────────────────────────────────────────────────
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob: https://github.com https://avatars.githubusercontent.com; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'")


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers.setdefault("Content-Security-Policy", CSP)
    if IS_PRODUCTION:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


@app.errorhandler(429)
def rate_limit_handler(e):
    return jsonify({"error": "Rate limit exceeded. Please slow down and try again later."}), 429


@app.errorhandler(413)
def too_large(e):
    return jsonify({"error": "File too large (max 16 MB)"}), 413


@app.errorhandler(Exception)
def unhandled(e):
    if isinstance(e, HTTPException):
        if request.path.startswith("/api/"):
            return jsonify({"error": e.description}), e.code
        return e
    log.exception("Unhandled error on %s", request.path)  # also reported to Sentry when enabled
    if request.path.startswith("/api/"):
        return jsonify({"error": "Internal server error. The problem has been logged."}), 500
    return "Internal server error", 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=False, port=port, threaded=True, use_reloader=False)

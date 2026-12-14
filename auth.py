import re
from datetime import datetime, timezone

from flask import Blueprint, current_app, g, jsonify, redirect, render_template, request
from flask_jwt_extended import (create_access_token, create_refresh_token, decode_token, get_jwt,
                                get_jwt_identity, jwt_required, set_access_cookies, set_refresh_cookies,
                                unset_jwt_cookies, verify_jwt_in_request)

from mailer import read_token, send_password_reset, send_verification
from models import APIKey, TokenBlocklist, User, db, utcnow
from security import login_required, scans_today
from utils.validator import validate_password_strength

auth_bp = Blueprint("auth", __name__)

GENERIC_RESET_MSG = "If an account exists for that email, a reset link is on its way."


def validate_email(email: str) -> bool:
    return bool(re.match(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$", email)) and len(email) <= 120


def _json():
    return request.get_json(silent=True) or {}


def _revoke(jti: str, exp: int):
    if jti and not TokenBlocklist.query.filter_by(jti=jti).first():
        db.session.add(TokenBlocklist(jti=jti, expires_at=datetime.fromtimestamp(exp, timezone.utc).replace(tzinfo=None)))


def _session_response(user: User, status=200, message="OK"):
    claims = {"ver": user.token_version}
    resp = jsonify({"message": message, "user": user.to_dict()})
    set_access_cookies(resp, create_access_token(identity=str(user.id), additional_claims=claims))
    set_refresh_cookies(resp, create_refresh_token(identity=str(user.id), additional_claims=claims))
    return resp, status


# ── pages ─────────────────────────────────────────────────────────────
@auth_bp.route("/login")
def login_page():
    return render_template("login.html")


@auth_bp.route("/register")
def register_page():
    return render_template("register.html")


@auth_bp.route("/forgot-password")
def forgot_page():
    return render_template("forgot.html")


@auth_bp.route("/reset-password")
def reset_page():
    return render_template("reset.html")


@auth_bp.route("/settings")
def settings_page():
    return redirect("/#/settings")


@auth_bp.route("/verify-email")
def verify_email():
    data = read_token("verify", request.args.get("token", ""), max_age=48 * 3600)
    user = db.session.get(User, data["uid"]) if data else None
    if not user or user.email != data.get("email"):
        return redirect("/#/settings?verified=invalid")
    user.email_verified = True
    db.session.commit()
    return redirect("/#/settings?verified=1")


# ── API ───────────────────────────────────────────────────────────────
@auth_bp.route("/api/auth/register", methods=["POST"])
def register():
    data = _json()
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not username or not email or not password:
        return jsonify({"error": "All fields are required"}), 400
    if not re.match(r"^[a-zA-Z0-9_]{3,30}$", username):
        return jsonify({"error": "Username must be 3–30 letters, numbers or underscores"}), 400
    if not validate_email(email):
        return jsonify({"error": "Invalid email address"}), 400
    ok, msg = validate_password_strength(password)
    if not ok:
        return jsonify({"error": msg}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({"error": "Username already taken"}), 409
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email already registered"}), 409

    user = User(username=username, email=email)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    send_verification(user)
    return _session_response(user, 201, "Account created. Check your email to verify your address.")


@auth_bp.route("/api/auth/login", methods=["POST"])
def login():
    data = _json()
    login_id = (data.get("username") or "").strip()
    password = data.get("password") or ""
    if not login_id or not password:
        return jsonify({"error": "Username and password required"}), 400
    user = User.query.filter((User.username == login_id) | (User.email == login_id.lower())).first()
    if not user or not user.check_password(password):
        return jsonify({"error": "Invalid credentials"}), 401
    if not user.is_active:
        return jsonify({"error": "Account suspended"}), 403
    return _session_response(user, message="Login successful")


@auth_bp.route("/api/auth/refresh", methods=["POST"])
@jwt_required(refresh=True)
def refresh():
    user = db.session.get(User, int(get_jwt_identity()))
    if not user or not user.is_active or get_jwt().get("ver", 0) != user.token_version:
        resp = jsonify({"error": "Session expired. Please sign in again."})
        unset_jwt_cookies(resp)
        return resp, 401
    resp = jsonify({"message": "refreshed", "user": user.to_dict()})
    set_access_cookies(resp, create_access_token(identity=str(user.id), additional_claims={"ver": user.token_version}))
    return resp


@auth_bp.route("/api/auth/logout", methods=["POST"])
def logout():
    # Revoke whatever we can find: the access token (cookie or header) and the refresh cookie.
    try:
        verify_jwt_in_request(optional=True)
        claims = get_jwt()
        if claims:
            _revoke(claims["jti"], claims["exp"])
    except Exception:
        pass
    refresh_cookie = request.cookies.get(current_app.config.get("JWT_REFRESH_COOKIE_NAME", "refresh_token_cookie"))
    if refresh_cookie:
        try:
            rc = decode_token(refresh_cookie)
            _revoke(rc["jti"], rc["exp"])
        except Exception:
            pass
    db.session.commit()
    resp = jsonify({"message": "Logged out"})
    unset_jwt_cookies(resp)
    return resp


@auth_bp.route("/api/auth/me")
@login_required(verified=False)
def me():
    d = g.user.to_dict()
    d["quota"] = {"scans_today": scans_today(g.user.id), "daily_limit": current_app.config["DAILY_SCAN_QUOTA"]}
    d["email_verification_required"] = current_app.config["REQUIRE_EMAIL_VERIFICATION"]
    return jsonify(d)


@auth_bp.route("/api/auth/resend-verification", methods=["POST"])
@login_required(verified=False)
def resend_verification():
    if g.user.email_verified:
        return jsonify({"message": "Your email is already verified"})
    send_verification(g.user)
    return jsonify({"message": "Verification email sent"})


@auth_bp.route("/api/auth/forgot", methods=["POST"])
def forgot():
    email = (_json().get("email") or "").strip().lower()
    user = User.query.filter_by(email=email).first() if validate_email(email) else None
    if user and user.is_active:
        send_password_reset(user)
    # Same answer either way so the endpoint can't be used to discover accounts.
    return jsonify({"message": GENERIC_RESET_MSG})


@auth_bp.route("/api/auth/reset", methods=["POST"])
def reset_password():
    data = _json()
    payload = read_token("reset", data.get("token", ""), max_age=3600)
    user = db.session.get(User, payload["uid"]) if payload else None
    if not user or payload.get("v") != user.token_version:
        return jsonify({"error": "This reset link is invalid or has already been used."}), 400
    ok, msg = validate_password_strength(data.get("password") or "")
    if not ok:
        return jsonify({"error": msg}), 400
    user.set_password(data["password"])
    user.token_version += 1          # signs out every existing session
    user.email_verified = True       # they proved control of the inbox
    db.session.commit()
    resp = jsonify({"message": "Password updated. Sign in with your new password."})
    unset_jwt_cookies(resp)
    return resp


@auth_bp.route("/api/auth/change-password", methods=["POST"])
@login_required(verified=False)
def change_password():
    data = _json()
    if not g.user.check_password(data.get("current_password") or ""):
        return jsonify({"error": "Current password is incorrect"}), 400
    ok, msg = validate_password_strength(data.get("new_password") or "")
    if not ok:
        return jsonify({"error": msg}), 400
    g.user.set_password(data["new_password"])
    g.user.token_version += 1
    db.session.commit()
    return _session_response(g.user, message="Password changed. Other sessions were signed out.")


@auth_bp.route("/api/settings/keys", methods=["GET"])
@login_required(verified=False)
def get_keys():
    keys = g.user.api_keys
    mask = lambda v: ("••••" + v[-4:]) if v else ""  # noqa: E731
    if not keys:
        return jsonify({"shodan": "", "virustotal": "", "hibp": ""})
    return jsonify({"shodan": mask(keys.get_shodan()), "virustotal": mask(keys.get_virustotal()), "hibp": mask(keys.get_hibp())})


@auth_bp.route("/api/settings/keys", methods=["POST"])
@login_required(verified=False)
def save_keys():
    data = _json()
    keys = g.user.api_keys or APIKey(user_id=g.user.id)
    for name in ("shodan", "virustotal", "hibp"):
        value = (data.get(name) or "").strip()
        if len(value) > 200:
            return jsonify({"error": f"{name} key looks too long"}), 400
        if value:
            getattr(keys, f"set_{name}")(value)
    if not g.user.api_keys:
        db.session.add(keys)
    db.session.commit()
    return jsonify({"message": "API keys saved securely"})


def purge_expired_tokens():
    TokenBlocklist.query.filter(TokenBlocklist.expires_at < utcnow()).delete()
    db.session.commit()

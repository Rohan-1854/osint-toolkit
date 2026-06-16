from flask import Blueprint, request, jsonify, render_template
from flask_jwt_extended import (
    create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity, get_jwt
)
from models import db, User, APIKey, ScanHistory
from utils.validator import validate_text, validate_password_strength
import re
from datetime import timedelta

auth_bp = Blueprint("auth", __name__)
jwt_blocklist = set()

def validate_email(email: str) -> bool:
    return bool(re.match(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$", email))

@auth_bp.route("/login")
def login_page():
    return render_template("login.html")

@auth_bp.route("/register")
def register_page():
    return render_template("register.html")

@auth_bp.route("/settings")
@jwt_required(optional=True)
def settings_page():
    return render_template("settings.html")

@auth_bp.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json()
    username = (data.get("username") or "").strip()
    email    = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not username or not email or not password:
        return jsonify({"error": "All fields are required"}), 400
    if len(username) < 3 or len(username) > 30:
        return jsonify({"error": "Username must be 3–30 characters"}), 400
    if not re.match(r"^[a-zA-Z0-9_]+$", username):
        return jsonify({"error": "Username can only contain letters, numbers, and underscores"}), 400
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

    access_token  = create_access_token(identity=str(user.id), expires_delta=timedelta(hours=24))
    refresh_token = create_refresh_token(identity=str(user.id))
    return jsonify({"message": "Account created", "access_token": access_token,
                    "refresh_token": refresh_token, "user": user.to_dict()}), 201

@auth_bp.route("/api/auth/login", methods=["POST"])
def login():
    data     = request.get_json()
    login_id = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not login_id or not password:
        return jsonify({"error": "Username and password required"}), 400

    user = User.query.filter(
        (User.username == login_id) | (User.email == login_id.lower())
    ).first()

    if not user or not user.check_password(password):
        return jsonify({"error": "Invalid credentials"}), 401
    if not user.is_active:
        return jsonify({"error": "Account suspended"}), 403

    access_token  = create_access_token(identity=str(user.id), expires_delta=timedelta(hours=24))
    refresh_token = create_refresh_token(identity=str(user.id))
    return jsonify({"message": "Login successful", "access_token": access_token,
                    "refresh_token": refresh_token, "user": user.to_dict()})

@auth_bp.route("/api/auth/logout", methods=["POST"])
@jwt_required()
def logout():
    jti = get_jwt()["jti"]
    jwt_blocklist.add(jti)
    return jsonify({"message": "Logged out successfully"})

@auth_bp.route("/api/auth/me")
@jwt_required()
def me():
    user = User.query.get(get_jwt_identity())
    if not user:
        return jsonify({"error": "User not found"}), 404
    return jsonify(user.to_dict())

@auth_bp.route("/api/auth/refresh", methods=["POST"])
@jwt_required(refresh=True)
def refresh():
    access_token = create_access_token(identity=str(get_jwt_identity()),
                                       expires_delta=timedelta(hours=24))
    return jsonify({"access_token": access_token})

@auth_bp.route("/api/settings/keys", methods=["GET"])
@jwt_required()
def get_keys():
    user = User.query.get(get_jwt_identity())
    keys = user.api_keys
    if not keys:
        return jsonify({"shodan": "", "virustotal": "", "hibp": ""})
    return jsonify({
        "shodan":      "****" + keys.get_shodan()[-4:]    if keys.get_shodan()    else "",
        "virustotal":  "****" + keys.get_virustotal()[-4:] if keys.get_virustotal() else "",
        "hibp":        "****" + keys.get_hibp()[-4:]      if keys.get_hibp()      else "",
    })

@auth_bp.route("/api/settings/keys", methods=["POST"])
@jwt_required()
def save_keys():
    user = User.query.get(get_jwt_identity())
    data = request.get_json()
    keys = user.api_keys or APIKey(user_id=user.id)

    if data.get("shodan"):     keys.set_shodan(data["shodan"].strip())
    if data.get("virustotal"): keys.set_virustotal(data["virustotal"].strip())
    if data.get("hibp"):       keys.set_hibp(data["hibp"].strip())

    if not user.api_keys:
        db.session.add(keys)
    db.session.commit()
    return jsonify({"message": "API keys saved securely"})

@auth_bp.route("/api/scans/history")
@jwt_required()
def scan_history():
    user  = User.query.get(get_jwt_identity())
    scans = ScanHistory.query.filter_by(user_id=user.id)\
                             .order_by(ScanHistory.created_at.desc())\
                             .limit(50).all()
    return jsonify([s.to_dict() for s in scans])


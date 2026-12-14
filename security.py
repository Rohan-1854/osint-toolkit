"""Authentication helpers shared by the app and auth blueprints."""
from functools import wraps

from flask import current_app, g, jsonify, request
from flask_jwt_extended import decode_token, get_jwt, get_jwt_identity, verify_jwt_in_request
from flask_limiter.util import get_remote_address

from models import ScanHistory, User, db, utcnow


def current_user_or_none():
    return getattr(g, "user", None)


def login_required(verified: bool | None = None):
    """Require a valid JWT (cookie or header) for an active user.

    verified: require a confirmed email. Defaults to the REQUIRE_EMAIL_VERIFICATION setting.
    """
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            verify_jwt_in_request()
            user = db.session.get(User, int(get_jwt_identity()))
            if not user or not user.is_active:
                return jsonify({"error": "Account not found or suspended"}), 403
            if get_jwt().get("ver", 0) != user.token_version:
                return jsonify({"error": "Session expired. Please sign in again.", "code": "token_revoked"}), 401
            need = current_app.config["REQUIRE_EMAIL_VERIFICATION"] if verified is None else verified
            if need and not user.email_verified:
                return jsonify({"error": "Please verify your email address first. Check your inbox or resend it from Settings.",
                                "code": "email_unverified"}), 403
            g.user = user
            return fn(*args, **kwargs)
        return wrapper
    return deco


def rate_limit_key() -> str:
    """Rate-limit per signed-in user when possible (fair across NAT/shared IPs), else per IP."""
    token = request.cookies.get(current_app.config.get("JWT_ACCESS_COOKIE_NAME", "access_token_cookie"))
    auth = request.headers.get("Authorization", "")
    if not token and auth.startswith("Bearer "):
        token = auth[7:]
    if token:
        try:
            return f"user:{decode_token(token)['sub']}"
        except Exception:
            pass
    return f"ip:{get_remote_address()}"


def scans_today(user_id: int) -> int:
    from datetime import timedelta
    since = utcnow() - timedelta(days=1)
    return ScanHistory.query.filter(ScanHistory.user_id == user_id, ScanHistory.created_at >= since).count()

"""Outgoing email (verification, password reset).

With SMTP_HOST unset (local development) the message is written to the log
instead, so links can be copied from the server console.
"""
import smtplib
import ssl
from email.message import EmailMessage

from flask import current_app
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer


def _serializer(purpose: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt=f"osint-{purpose}")


def make_token(purpose: str, payload: dict) -> str:
    return _serializer(purpose).dumps(payload)


def read_token(purpose: str, token: str, max_age: int) -> dict | None:
    try:
        return _serializer(purpose).loads(token, max_age=max_age)
    except (BadSignature, SignatureExpired):
        return None


def send_mail(to: str, subject: str, body: str) -> bool:
    cfg = current_app.config
    if not cfg["SMTP_HOST"]:
        current_app.logger.warning("SMTP not configured. Email to %s | %s\n%s", to, subject, body)
        return False
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = cfg["SMTP_FROM"], to, subject
    msg.set_content(body)
    try:
        if cfg["SMTP_USE_SSL"]:
            server = smtplib.SMTP_SSL(cfg["SMTP_HOST"], cfg["SMTP_PORT"], context=ssl.create_default_context(), timeout=15)
        else:
            server = smtplib.SMTP(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=15)
            server.starttls(context=ssl.create_default_context())
        with server:
            if cfg["SMTP_USER"]:
                server.login(cfg["SMTP_USER"], cfg["SMTP_PASSWORD"])
            server.send_message(msg)
        return True
    except Exception:
        current_app.logger.exception("Failed to send email to %s", to)
        return False


def send_verification(user) -> bool:
    token = make_token("verify", {"uid": user.id, "email": user.email})
    link = f"{current_app.config['PUBLIC_BASE_URL']}/verify-email?token={token}"
    return send_mail(user.email, "Verify your OSINT Toolkit email",
                     f"Hi {user.username},\n\nConfirm your email address by opening this link "
                     f"(valid for 48 hours):\n\n{link}\n\nIf you didn't create an account, ignore this email.")


def send_password_reset(user) -> bool:
    # Binding the token to the current token_version makes it single-use:
    # a successful reset bumps the version and invalidates the link.
    token = make_token("reset", {"uid": user.id, "v": user.token_version})
    link = f"{current_app.config['PUBLIC_BASE_URL']}/reset-password?token={token}"
    return send_mail(user.email, "Reset your OSINT Toolkit password",
                     f"Hi {user.username},\n\nReset your password with this link (valid for 1 hour):\n\n{link}\n\n"
                     f"If you didn't ask for this, you can ignore this email; your password is unchanged.")

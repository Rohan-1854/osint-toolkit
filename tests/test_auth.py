from conftest import csrf, register

from mailer import make_token
from models import TokenBlocklist, User, db


def test_register_sets_httponly_cookies_and_returns_no_tokens(client):
    r = register(client)
    assert r.status_code == 201
    assert "access_token" not in r.json and "refresh_token" not in r.json
    set_cookies = r.headers.getlist("Set-Cookie")
    access = next(c for c in set_cookies if c.startswith("access_token_cookie="))
    assert "HttpOnly" in access and "SameSite=Lax" in access
    assert client.get("/api/auth/me").status_code == 200


def test_state_changing_request_without_csrf_header_is_rejected(client):
    register(client)
    assert client.post("/api/settings/keys", json={"shodan": "x"}).status_code == 401
    assert client.post("/api/settings/keys", json={"shodan": "abc123"}, headers=csrf(client)).status_code == 200


def test_api_keys_are_encrypted_and_masked(client, app):
    register(client)
    client.post("/api/settings/keys", json={"shodan": "SECRETKEY1234"}, headers=csrf(client))
    with app.app_context():
        stored = User.query.first().api_keys.shodan_enc
    assert "SECRETKEY1234" not in stored
    assert client.get("/api/settings/keys").json["shodan"].endswith("1234")


def test_logout_revokes_tokens_in_database(client, app):
    register(client)
    access = client.get_cookie("access_token_cookie").value
    assert client.post("/api/auth/logout", headers=csrf(client)).status_code == 200
    with app.app_context():
        assert TokenBlocklist.query.count() == 2  # access + refresh
    # Replaying the old token must fail even though the cookie was cleared client-side.
    r = client.get("/api/auth/me", headers={"Authorization": f"Bearer {access}"})
    assert r.status_code == 401


def test_refresh_issues_new_access_cookie(client):
    register(client)
    r = client.post("/api/auth/refresh", headers=csrf(client, "csrf_refresh_token"))
    assert r.status_code == 200
    assert any(c.startswith("access_token_cookie=") for c in r.headers.getlist("Set-Cookie"))


def test_login_wrong_password(client):
    register(client)
    assert client.post("/api/auth/login", json={"username": "alice", "password": "nope"}).status_code == 401


def test_forgot_password_does_not_reveal_accounts(client):
    register(client)
    a = client.post("/api/auth/forgot", json={"email": "alice@example.test"}).json
    b = client.post("/api/auth/forgot", json={"email": "nobody@example.test"}).json
    assert a == b


def test_password_reset_is_single_use_and_signs_out_sessions(client, app):
    register(client)
    old_access = client.get_cookie("access_token_cookie").value
    with app.app_context():
        u = User.query.first()
        token = make_token("reset", {"uid": u.id, "v": u.token_version})
    r = client.post("/api/auth/reset", json={"token": token, "password": "NewStr0ngPass!"})
    assert r.status_code == 200
    assert client.post("/api/auth/reset", json={"token": token, "password": "Another1Pass!"}).status_code == 400
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {old_access}"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "alice", "password": "NewStr0ngPass!"}).status_code == 200


def test_email_verification_link(client, app):
    register(client)
    with app.app_context():
        u = User.query.first()
        token = make_token("verify", {"uid": u.id, "email": u.email})
    r = client.get(f"/verify-email?token={token}")
    assert r.status_code == 302 and "verified=1" in r.headers["Location"]
    with app.app_context():
        assert db.session.get(User, u.id).email_verified


def test_unverified_users_blocked_when_verification_required(client, app, fake_modules):
    app.config["REQUIRE_EMAIL_VERIFICATION"] = True
    try:
        register(client)
        r = client.post("/api/osint/scan", json={"domain": "example.com", "modules": "all"}, headers=csrf(client))
        assert r.status_code == 403 and r.json["code"] == "email_unverified"
    finally:
        app.config["REQUIRE_EMAIL_VERIFICATION"] = False


def test_security_headers(client):
    r = client.get("/")
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"

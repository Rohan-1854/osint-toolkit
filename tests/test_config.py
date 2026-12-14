import importlib

import pytest


def _reload_config(monkeypatch, **env):
    for k in ("SECRET_KEY", "JWT_SECRET_KEY", "ENCRYPTION_KEY", "DATABASE_URL"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    import config
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: False)
    return importlib.reload(config)


def test_production_refuses_to_start_without_secrets(monkeypatch):
    config = _reload_config(monkeypatch, APP_ENV="production", DATABASE_URL="postgresql://u:p@db/x")
    with pytest.raises(config.ConfigError, match="SECRET_KEY"):
        config.load_app_config()


def test_production_rejects_placeholder_values(monkeypatch):
    config = _reload_config(monkeypatch, APP_ENV="production", DATABASE_URL="postgresql://u:p@db/x",
                            SECRET_KEY="change-this-to-a-random-64-char-string", JWT_SECRET_KEY="x" * 64,
                            ENCRYPTION_KEY="not-a-fernet-key")
    with pytest.raises(config.ConfigError):
        config.load_app_config()


def test_postgres_url_is_normalised(monkeypatch):
    import base64
    config = _reload_config(monkeypatch, APP_ENV="production", DATABASE_URL="postgres://u:p@db:5432/x",
                            SECRET_KEY="s" * 64, JWT_SECRET_KEY="j" * 64,
                            ENCRYPTION_KEY=base64.urlsafe_b64encode(b"k" * 32).decode())
    cfg = config.load_app_config()
    assert cfg["SQLALCHEMY_DATABASE_URI"] == "postgresql+psycopg://u:p@db:5432/x"
    assert cfg["JWT_COOKIE_SECURE"] is True


def teardown_module():
    import config
    importlib.reload(config)

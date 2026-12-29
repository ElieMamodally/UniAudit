"""Configuration de déploiement (Render / production) et cohérence du Blueprint."""
from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml
from uniaudit_api import config

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for key in list(os.environ):
        if key.startswith("UNIAUDIT_"):
            monkeypatch.delenv(key, raising=False)
    config.get_settings.cache_clear()
    yield
    config.get_settings.cache_clear()


def prod_env(monkeypatch, **extra: str) -> None:
    values = {
        "UNIAUDIT_ENV": "prod",
        "UNIAUDIT_SESSION_SECRET": "s" * 48,
        "UNIAUDIT_SECRETS_KEY": "a" * 44,
        "UNIAUDIT_IP_PSEUDONYMIZATION_SALT": "sel-de-prod-unique",
        "UNIAUDIT_COOKIE_SECURE": "true",
        "UNIAUDIT_DATABASE_ADMIN_URL": "postgres://owner:p%40ss@dpg-x.internal:5432/uniaudit",
        "UNIAUDIT_FRONTEND_ORIGIN": "https://uniaudit.example.org, https://app.example.org/",
    }
    values.update(extra)
    for k, v in values.items():
        monkeypatch.setenv(k, v)


@pytest.mark.parametrize("raw,expected", [
    ("postgres://u:p@h:5432/db", "postgresql+psycopg://u:p@h:5432/db"),
    ("postgresql://u:p@h:5432/db", "postgresql+psycopg://u:p@h:5432/db"),
    ("postgresql+psycopg://u:p@h:5432/db", "postgresql+psycopg://u:p@h:5432/db"),
])
def test_normalize_db_url(raw, expected):
    assert config._normalize_db_url(raw) == expected


def test_frontend_origins_multi():
    assert config.Settings(frontend_origin="https://a.test/, https://b.test/").frontend_origins == [
        "https://a.test", "https://b.test"
    ]


def test_prod_requires_secrets(monkeypatch):
    prod_env(monkeypatch, UNIAUDIT_SECRETS_KEY="")
    with pytest.raises(RuntimeError, match="configuration de production incomplète"):
        config.get_settings()


def test_prod_derives_app_role_when_enabled(monkeypatch):
    prod_env(monkeypatch, UNIAUDIT_DATABASE_URL="postgres://owner:p%40ss@dpg-x.internal:5432/uniaudit",
             UNIAUDIT_APP_DB_PASSWORD="p@ss/w+d")
    s = config.get_settings()
    assert s.database_url == "postgresql+psycopg://uniaudit_app:p%40ss%2Fw%2Bd@dpg-x.internal:5432/uniaudit"
    assert s.database_url != s.database_admin_url


def test_prod_rejects_single_role_by_default(monkeypatch):
    prod_env(monkeypatch, UNIAUDIT_DATABASE_URL="postgres://owner:p%40ss@dpg-x.internal:5432/uniaudit")
    with pytest.raises(RuntimeError, match="rôle applicatif"):
        config.get_settings()


def test_prod_single_role_fallback_keeps_url(monkeypatch):
    prod_env(monkeypatch, UNIAUDIT_DATABASE_URL="postgres://owner:p%40ss@dpg-x.internal:5432/uniaudit",
             UNIAUDIT_ALLOW_SINGLE_ROLE="true", UNIAUDIT_APP_DB_PASSWORD="unused")
    s = config.get_settings()
    assert s.database_url == s.database_admin_url
    assert s.allow_single_role is True


def test_render_blueprint_invariants():
    bp = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))
    services = {s["name"]: s for s in bp["services"]}
    regions = {bp["databases"][0]["region"], *(s.get("region") for s in bp["services"])}
    assert regions == {"frankfurt"}, "toutes les ressources doivent partager la région (réseau privé)"
    assert bp["databases"][0]["ipAllowList"] == []
    assert services["uniaudit-redis"]["ipAllowList"] == []
    assert services["uniaudit-api"]["disk"]["mountPath"] == "/data"
    assert "/tmp/celerybeat-schedule" in services["uniaudit-beat"]["dockerCommand"]
    for name in ("uniaudit-worker", "uniaudit-beat"):
        env = {e["key"]: e for e in services[name]["envVars"]}
        assert env["UNIAUDIT_SECRETS_KEY"]["fromService"]["name"] == "uniaudit-api"
        assert env["UNIAUDIT_PUBLIC_URL"]["fromService"]["name"] == "uniaudit-api"
        assert env["UNIAUDIT_FRONTEND_ORIGIN"]["fromService"]["name"] == "uniaudit-api"
        assert env["UNIAUDIT_ALLOW_SINGLE_ROLE"]["value"] == "true"
    dockerfile = (ROOT / "infra/docker/web.Dockerfile").read_text(encoding="utf-8")
    assert "NGINX_ENVSUBST_FILTER" in dockerfile

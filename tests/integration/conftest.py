"""Tests d'intégration sur PostgreSQL réel (RLS, triggers, API complète).

Base dédiée `uniaudit_test` recréée à chaque session ; l'API s'y connecte avec le rôle
applicatif `uniaudit_app` (sans BYPASSRLS), comme en production.
Prérequis : PostgreSQL 16 sur UNIAUDIT_TEST_PG (défaut localhost:55432, postgres/postgres).
"""
from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

import psycopg
import pyotp
import pytest

PG = os.environ.get("UNIAUDIT_TEST_PG", "localhost:55432")
ADMIN_BASE = f"postgresql://postgres:postgres@{PG}"
DB = "uniaudit_test"
ROOT = Path(__file__).resolve().parents[2]

os.environ.update({
    "UNIAUDIT_ENV": "test",
    "UNIAUDIT_DATABASE_URL": f"postgresql+psycopg://uniaudit_app:uniaudit_app@{PG}/{DB}",
    "UNIAUDIT_DATABASE_ADMIN_URL": f"postgresql+psycopg://postgres:postgres@{PG}/{DB}",
    "UNIAUDIT_CELERY_EAGER": "true",
    "UNIAUDIT_REQUEST_DELAY_S": "0",
    "UNIAUDIT_LIBRARY_PATH": str(ROOT / "library"),
})
sys.path.insert(0, str(ROOT / "tests" / "unit"))

pytestmark = pytest.mark.db


def _pg_available() -> bool:
    try:
        psycopg.connect(f"{ADMIN_BASE}/postgres", connect_timeout=3).close()
        return True
    except psycopg.OperationalError:
        return False


@pytest.fixture(scope="session")
def database(tmp_path_factory):
    if not _pg_available():
        pytest.skip("PostgreSQL de test indisponible")
    os.environ["UNIAUDIT_STORAGE_DIR"] = str(tmp_path_factory.mktemp("storage"))
    with psycopg.connect(f"{ADMIN_BASE}/postgres", autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
        c.execute(f"CREATE DATABASE {DB}")
    from alembic import command
    from alembic.config import Config
    from uniaudit_api.config import get_settings
    from uniaudit_api.db import reset_engine

    get_settings.cache_clear()
    reset_engine()
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "head")
    yield
    reset_engine()


@pytest.fixture(scope="session")
def admin_conn(database):
    """Connexion propriétaire (superutilisateur) pour préparer les données et inspecter."""
    with psycopg.connect(f"{ADMIN_BASE}/{DB}", autocommit=True) as c:
        yield c


class World:
    """Deux organisations (PME et e-commerce) et un utilisateur par rôle."""

    def __init__(self):
        self.orgs: dict[str, uuid.UUID] = {}
        self.users: dict[str, dict] = {}


PASSWORD = "Correct-Horse-Battery-42"


@pytest.fixture(scope="session")
def world(database) -> World:
    from uniaudit_api.db import new_session
    from uniaudit_api.models import Membership, Organization, User
    from uniaudit_api.security import encrypt_secret, hash_password
    from uniaudit_api.services.library_service import sync_definitions

    w = World()
    db = new_session(platform=True)
    sync_definitions(db)
    for code, name, profile in (("a", "PME Alpha", "pme"), ("b", "Boutique Beta", "ecommerce")):
        o = Organization(name=name, sector=profile, profile_code=profile)
        db.add(o)
        db.flush()
        w.orgs[code] = o.id
    pwd = hash_password(PASSWORD)
    for key, org, role in (("admin_a", "a", "org_admin"), ("auditor_a", "a", "auditor"),
                           ("tech_a", "a", "tech_lead"), ("reader_a", "a", "reader"),
                           ("external_a", "a", "external_auditor"), ("admin_b", "b", "org_admin")):
        secret = pyotp.random_base32()
        privileged = role in ("org_admin", "auditor")
        u = User(email=f"{key}@example.com", full_name=key, password_hash=pwd, mfa_enabled=privileged,
                 mfa_secret_enc=encrypt_secret(secret) if privileged else None)
        db.add(u)
        db.flush()
        db.add(Membership(user_id=u.id, organization_id=w.orgs[org], role=role))
        w.users[key] = {"id": u.id, "email": u.email, "secret": secret, "org": w.orgs[org]}
    db.commit()
    db.close()
    return w


@pytest.fixture()
def client(database):
    from fastapi.testclient import TestClient
    from uniaudit_api.main import create_app
    from uniaudit_api.routes import auth

    auth._ip_attempts.clear()

    return TestClient(create_app(), base_url="https://testserver")


def login(client, world: World, key: str):
    u = world.users[key]
    with psycopg.connect(f"{ADMIN_BASE}/{DB}", autocommit=True) as c:  # connexions répétées dans la même fenêtre TOTP
        c.execute("UPDATE users SET mfa_last_step = NULL WHERE id = %s", (u["id"],))
    body = {"email": u["email"], "password": PASSWORD}
    if u["secret"] and key.split("_")[0] in ("admin", "auditor"):
        body["otp"] = pyotp.TOTP(u["secret"]).now()
    r = client.post("/api/v1/auth/login", json=body)
    assert r.status_code == 200, r.text
    client.headers.update({"X-CSRF-Token": r.json()["csrf_token"], "X-Organization-Id": str(u["org"])})
    return r.json()

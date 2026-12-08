"""Sécurité de l'API : authentification, CSRF, isolation RLS, RBAC, preuves en ajout seul."""
from __future__ import annotations

import uuid

import psycopg
import pytest
from conftest import PASSWORD, login
from sqlalchemy import select, text

pytestmark = pytest.mark.db


def test_login_wrong_password_is_generic_and_locks(client, world):
    from uniaudit_api.config import get_settings

    email = world.users["reader_a"]["email"]
    r = client.post("/api/v1/auth/login", json={"email": "inconnu@example.com", "password": "x" * 12})
    unknown = r.json()
    for _ in range(get_settings().login_max_failures):
        r = client.post("/api/v1/auth/login", json={"email": email, "password": "mauvais-mot-de-passe"})
        assert r.status_code == 401
        assert r.json() == unknown  # même message : pas d'énumération des comptes
    r = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 429  # compte verrouillé, même avec le bon mot de passe


def test_unlock_reader(admin_conn, world):
    admin_conn.execute("update users set locked_until = null, failed_logins = 0 where email = %s",
                       (world.users["reader_a"]["email"],))


def test_mfa_required_for_privileged_roles(client, world):
    u = world.users["admin_a"]
    r = client.post("/api/v1/auth/login", json={"email": u["email"], "password": PASSWORD})
    assert r.status_code == 401 and r.json()["error"] == "mfa_required"


def test_auditor_without_mfa_gets_setup_only_session(client, admin_conn, world):
    u = world.users["auditor_a"]
    row = admin_conn.execute("select mfa_secret_enc from users where email = %s", (u["email"],)).fetchone()
    admin_conn.execute("update users set mfa_enabled = false, mfa_secret_enc = null where email = %s", (u["email"],))
    try:
        r = client.post("/api/v1/auth/login", json={"email": u["email"], "password": PASSWORD})
        assert r.status_code == 200
        me = r.json()
        assert me["mfa_required"] is True and me["mfa_ok"] is False
        r = client.get("/api/v1/findings", headers={"X-Organization-Id": str(world.orgs["a"])})
        assert r.status_code == 403  # session limitée à la configuration de la MFA
    finally:
        admin_conn.execute("update users set mfa_enabled = true, mfa_secret_enc = %s where email = %s",
                           (row[0], u["email"]))
        client.cookies.clear()


def test_session_and_csrf(client, world):
    assert client.get("/api/v1/assets").status_code == 401
    login(client, world, "admin_a")
    token = client.headers.pop("X-CSRF-Token")
    r = client.post("/api/v1/assets", json={"type": "website", "name": "x", "address": "x.example.test"})
    assert r.status_code == 403 and r.json()["error"] == "csrf"
    client.headers["X-CSRF-Token"] = token
    r = client.post("/api/v1/assets", json={"type": "website", "name": "x", "address": "x.example.test"})
    assert r.status_code == 201


def test_security_headers(client):
    r = client.get("/api/v1/health")
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_cross_organization_access_is_404(client, world):
    login(client, world, "admin_a")
    client.headers["X-Organization-Id"] = str(world.orgs["b"])
    r = client.get("/api/v1/assets")
    assert r.status_code == 404  # non membre : indiscernable d'une organisation inexistante
    client.headers["X-Organization-Id"] = str(uuid.uuid4())
    assert client.get("/api/v1/assets").status_code == 404


def test_object_of_other_org_is_404(client, world):
    login(client, world, "admin_b")
    a = client.post("/api/v1/assets", json={"type": "server", "name": "srv-b", "address": "srv.b.example.test"}).json()
    other = type(client)(client.app, base_url="https://testserver")
    login(other, world, "admin_a")
    assert other.get(f"/api/v1/assets/{a['id']}").status_code == 404
    assert other.patch(f"/api/v1/assets/{a['id']}", json={"name": "piraté"}).status_code == 404


def test_rls_blocks_queries_without_filter(world, client):
    """Même une requête SANS filtre applicatif ne voit que l'organisation du contexte."""
    login(client, world, "admin_b")
    client.post("/api/v1/assets", json={"type": "website", "name": "shop-b", "address": "shop.b.example.test"})
    from uniaudit_api.db import new_session
    from uniaudit_api.models import Asset

    db = new_session(org_id=world.orgs["a"])
    orgs = {a.organization_id for a in db.scalars(select(Asset))}
    assert orgs <= {world.orgs["a"]}
    db.close()
    db = new_session()  # aucun contexte : rien n'est visible
    assert db.scalar(text("select count(*) from assets")) == 0
    db.close()
    db = new_session(org_id=world.orgs["a"])
    from uniaudit_api.models import Service

    db.add(Service(organization_id=world.orgs["b"], name="intrus"))
    with pytest.raises(Exception, match="row-level security"):
        db.commit()  # écriture dans une autre organisation refusée par WITH CHECK
    db.rollback()
    db.close()


def test_app_role_has_no_bypassrls(admin_conn):
    row = admin_conn.execute("select rolbypassrls, rolsuper from pg_roles where rolname = 'uniaudit_app'").fetchone()
    assert row == (False, False)


@pytest.mark.parametrize(("key", "method", "path", "body", "expected"), [
    ("reader_a", "post", "/api/v1/assets", {"type": "website", "name": "r", "address": "r.example.test"}, 403),
    ("reader_a", "get", "/api/v1/findings", None, 403),
    ("reader_a", "get", "/api/v1/dashboard", None, 200),
    ("tech_a", "post", "/api/v1/assets", {"type": "website", "name": "t", "address": "t.example.test"}, 403),
    ("tech_a", "get", "/api/v1/findings", None, 200),
    ("tech_a", "get", "/api/v1/organizations/current/members", None, 403),
    ("external_a", "get", "/api/v1/assets", None, 403),
    ("external_a", "get", "/api/v1/results", None, 200),
    ("external_a", "post", "/api/v1/audits", {"asset_ids": [str(uuid.uuid4())]}, 403),
    ("auditor_a", "post", "/api/v1/organizations/current/members", {"email": "n@example.com", "role": "reader"}, 403),
    ("auditor_a", "get", "/api/v1/organizations/current/audit-logs", None, 200),
    ("admin_a", "get", "/api/v1/admin/organizations", None, 403),
])
def test_rbac_matrix(client, world, key, method, path, body, expected):
    login(client, world, key)
    r = getattr(client, method)(path, json=body) if body is not None else getattr(client, method)(path)
    assert r.status_code == expected, r.text


def test_credentials_are_never_returned(client, world, admin_conn):
    login(client, world, "admin_a")
    a = client.post("/api/v1/assets", json={"type": "server", "name": "srv", "address": "srv.a.example.test"}).json()
    secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nTRES-SECRET\n-----END OPENSSH PRIVATE KEY-----"
    r = client.post(f"/api/v1/assets/{a['id']}/credentials",
                    json={"access_level": "ssh_readonly", "secret": {"username": "audit", "private_key": secret}})
    assert r.status_code == 201 and "TRES-SECRET" not in r.text
    assert "TRES-SECRET" not in client.get(f"/api/v1/assets/{a['id']}").text
    stored = admin_conn.execute("select secret_enc from target_credentials where asset_id = %s", (a["id"],)).fetchone()
    assert "TRES-SECRET" not in stored[0]  # chiffré au repos
    logs = admin_conn.execute("select detail::text from audit_logs").fetchall()
    assert all("TRES-SECRET" not in row[0] for row in logs)
    r = client.post(f"/api/v1/assets/{a['id']}/credentials",
                    json={"access_level": "ssh_readonly", "secret": {"username": "root", "password": "x"}})
    assert r.status_code == 400  # compte root refusé


def test_audit_refused_for_unvalidated_target(client, world, monkeypatch):
    from uniaudit_connectors.http import HTTPConnector

    called = []
    monkeypatch.setattr(HTTPConnector, "connect", lambda self: called.append(1))
    login(client, world, "admin_a")
    a = client.post("/api/v1/assets", json={"type": "website", "name": "nv", "address": "nv.example.test"}).json()
    r = client.post("/api/v1/audits", json={"asset_ids": [a["id"]]})
    assert r.status_code == 409 and "propriété non validée" in r.json()["message"]
    assert called == []  # aucune requête vers la cible
    logs = client.get("/api/v1/organizations/current/audit-logs?action=audit.refused").json()
    assert logs, "le refus doit être journalisé"


def test_evidence_and_journal_are_append_only(database, world):
    from uniaudit_api.config import get_settings

    url = get_settings().database_url.replace("+psycopg", "")
    with psycopg.connect(url, autocommit=True) as c:
        c.execute("select set_config('app.platform', 'on', false)")
        for sql in ("update audit_logs set action = 'x'", "delete from audit_logs",
                    "update evidence set sha256 = 'x'", "delete from evidence"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute(sql)

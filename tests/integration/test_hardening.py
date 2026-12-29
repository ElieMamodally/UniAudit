"""Durcissement : MFA (verrouillage, rejeu, promotion), adresse client, accès limités, exports, mode intégré."""
from __future__ import annotations

import time
import uuid

import pyotp
import pytest
from conftest import PASSWORD, login

API = "/api/v1"


def _creds(u, **kw):
    return {"email": u["email"], "password": PASSWORD, **kw}


def test_totp_failures_lock_account(client, world, admin_conn):
    u = world.users["admin_b"]
    try:
        for _ in range(5):
            assert client.post(f"{API}/auth/login", json=_creds(u, otp="abcdef")).status_code == 401
        good = pyotp.TOTP(u["secret"]).now()
        r = client.post(f"{API}/auth/login", json=_creds(u, otp=good))
        assert r.status_code == 429 and r.json()["error"] == "locked"
    finally:
        admin_conn.execute("UPDATE users SET locked_until = NULL, failed_logins = 0 WHERE id = %s", (u["id"],))


def test_totp_code_cannot_be_replayed(client, world, admin_conn):
    u = world.users["admin_b"]
    admin_conn.execute("UPDATE users SET mfa_last_step = NULL WHERE id = %s", (u["id"],))
    code = pyotp.TOTP(u["secret"]).at(int(time.time()) + 30)  # pas suivant : valable pendant tout le test
    assert client.post(f"{API}/auth/login", json=_creds(u, otp=code)).status_code == 200
    assert client.post(f"{API}/auth/login", json=_creds(u, otp=code)).status_code == 401
    admin_conn.execute("UPDATE users SET failed_logins = 0 WHERE id = %s", (u["id"],))


def test_promotion_requires_mfa_in_open_session(client, world, admin_conn):
    u = world.users["reader_a"]
    login(client, world, "reader_a")
    assert client.get(f"{API}/organizations/current").status_code == 200
    admin_conn.execute("UPDATE memberships SET role = 'org_admin' WHERE user_id = %s", (u["id"],))
    try:
        r = client.get(f"{API}/organizations/current/members")
        assert r.status_code == 403 and r.json()["error"] == "mfa_setup_required"
        assert client.get(f"{API}/auth/me").json()["mfa_ok"] is False
    finally:
        admin_conn.execute("UPDATE memberships SET role = 'reader' WHERE user_id = %s", (u["id"],))


def test_forwarded_for_does_not_choose_the_client_address(monkeypatch):
    from starlette.requests import Request
    from uniaudit_api import deps
    from uniaudit_api.config import get_settings

    def ip(**headers):
        raw = [(k.replace("_", "-").encode(), v.encode()) for k, v in headers.items()]
        return deps.client_ip(Request({"type": "http", "headers": raw, "client": ("10.0.0.1", 1)}))

    conf = get_settings().model_copy(update={"client_ip_header": "CF-Connecting-IP"})
    monkeypatch.setattr(deps, "get_settings", lambda: conf)
    assert ip(x_forwarded_for="6.6.6.6", cf_connecting_ip="198.51.100.7") == "198.51.100.7"
    assert ip(cf_connecting_ip="pas une adresse") == "10.0.0.1"


def test_external_auditor_invitation_keeps_its_expiry(client, world, admin_conn):
    login(client, world, "admin_a")
    email = f"ext-{uuid.uuid4().hex[:8]}@example.com"
    r = client.post(f"{API}/organizations/current/members",
                    json={"email": email, "role": "external_auditor", "expires_in_days": 10})
    link = r.json()["invitation_link"]
    assert "?token=" not in link  # le fragment n'atteint jamais les journaux du serveur
    token = link.split("#token=")[1]
    r = client.post(f"{API}/auth/invitations/accept",
                    json={"token": token, "full_name": "Ext", "password": "Une-Phrase-Assez-Longue-9"})
    assert r.status_code == 200, r.text
    days = admin_conn.execute("SELECT extract(day from m.expires_at - now()) FROM memberships m"
                              " JOIN users u ON u.id = m.user_id WHERE u.email = %s", (email,)).fetchone()[0]
    assert days in (9, 10)


def test_large_body_is_refused(client):
    r = client.post(f"{API}/auth/login", content=b"x" * (1024 * 1024 + 1))
    assert r.status_code == 413


@pytest.mark.parametrize("value,expected", [("=1+1", "'=1+1"), ("@x", "'@x"), ("ok", "ok"), (3, 3)])
def test_csv_formulas_are_neutralised(value, expected):
    from uniaudit_api.services.exports import csv_safe

    assert csv_safe(value) == expected


def test_smtp_failure_is_silent_and_links_stay_out_of_prod_logs(client, world, monkeypatch, caplog):
    from uniaudit_api.config import get_settings
    from uniaudit_api.services import notifications

    prod = get_settings().model_copy(update={"env": "prod"})
    monkeypatch.setattr(notifications, "get_settings", lambda: prod)
    with caplog.at_level("INFO"):
        assert notifications.send_email(["a@example.com"], "Sujet", "https://x/#token=SECRET") is False
    assert "SECRET" not in caplog.text
    down = prod.model_copy(update={"smtp_host": "127.0.0.1", "smtp_port": 9})
    monkeypatch.setattr(notifications, "get_settings", lambda: down)
    u = world.users["reader_a"]
    assert client.post(f"{API}/auth/password-reset/request", json={"email": u["email"]}).status_code == 202


def test_reports_cannot_load_external_resources():
    from uniaudit_api.services.reports import _no_fetch

    with pytest.raises(ValueError):
        _no_fetch("file:///etc/passwd")


def test_report_stored_in_database(client, world, monkeypatch):
    from uniaudit_api.config import get_settings
    from uniaudit_api.services import reports

    conf = get_settings().model_copy(update={"reports_in_db": True})
    monkeypatch.setattr(reports, "get_settings", lambda: conf)
    monkeypatch.setattr(reports, "html_to_pdf", lambda html: b"%PDF-simule")
    login(client, world, "admin_a")
    r = client.post(f"{API}/reports", json={"type": "executive"})
    assert r.status_code == 201, r.text
    got = client.get(f"{API}/reports/{r.json()['id']}/download")
    assert got.status_code == 200 and got.content == b"%PDF-simule"


def test_inline_mode_recovers_and_serves_web(database, world, monkeypatch, tmp_path, admin_conn):
    from fastapi.testclient import TestClient
    from uniaudit_api import main
    from uniaudit_api.config import get_settings
    from uniaudit_worker import inline

    run_id = uuid.uuid4()
    admin_conn.execute("INSERT INTO audit_runs (id, organization_id, trigger, status, asset_ids, progress_done,"
                       " progress_total, cancel_requested, summary) VALUES (%s, %s, 'manual', 'running', '[]', 0, 0,"
                       " false, '{}')", (run_id, world.orgs["b"]))
    web = tmp_path / "web"
    (web / "assets").mkdir(parents=True)
    (web / "index.html").write_text("<html>spa</html>")
    (web / "assets" / "a.js").write_text("1")
    (tmp_path / "secret.txt").write_text("secret")
    conf = get_settings().model_copy(update={"inline_worker": True, "web_dir": web})
    monkeypatch.setattr(main, "get_settings", lambda: conf)
    monkeypatch.setattr(inline, "_loop", lambda: None)
    with TestClient(main.create_app(), base_url="https://testserver") as c:
        assert "spa" in c.get("/connexion").text
        assert "default-src 'self'" in c.get("/").headers["content-security-policy"]
        assert "immutable" in c.get("/assets/a.js").headers["cache-control"]
        assert c.get("/assets/absent.js").status_code == 404
        assert c.get(f"{API}/inconnu").status_code == 404
        assert "secret" not in c.get("/%2e%2e/secret.txt").text
        assert inline._pool is not None
    assert inline._pool is None
    status = admin_conn.execute("SELECT status FROM audit_runs WHERE id = %s", (run_id,)).fetchone()[0]
    assert status == "failed"

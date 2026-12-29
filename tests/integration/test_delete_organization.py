"""Suppression d'une organisation : plateforme seulement, suspendue, vide, nom confirmé, trace conservée."""
from __future__ import annotations

import uuid

import pytest
from conftest import login

API = "/api/v1"


@pytest.fixture()
def platform(client, world, admin_conn):
    uid = world.users["admin_b"]["id"]
    admin_conn.execute("UPDATE users SET is_platform_admin = true WHERE id = %s", (uid,))
    login(client, world, "admin_b")
    yield client
    admin_conn.execute("UPDATE users SET is_platform_admin = false WHERE id = %s", (uid,))


def _create(client, name="À supprimer", **extra):
    r = client.post(f"{API}/admin/organizations", json={"name": name, **extra})
    assert r.status_code == 201, r.text
    return r.json()


def _suspend(client, org_id):
    assert client.patch(f"{API}/admin/organizations/{org_id}", json={"status": "suspended"}).status_code == 200


def _delete(client, org_id, name="À supprimer"):
    return client.post(f"{API}/admin/organizations/{org_id}/delete", json={"confirm_name": name})


def _listed(client, org_id):
    return next((o for o in client.get(f"{API}/admin/organizations").json() if o["id"] == org_id), None)


def test_delete_empty_suspended_organization(platform, admin_conn):
    org = _create(platform, admin_email="invite@example.com")
    token = org["invitation_link"].split("token=")[1]
    assert _listed(platform, org["id"])["deletable"] is False
    r = _delete(platform, org["id"])
    assert r.status_code == 409 and "active" in r.json()["message"]

    _suspend(platform, org["id"])
    assert _listed(platform, org["id"])["deletable"] is True
    assert _delete(platform, org["id"], "Autre nom").status_code == 400
    assert _listed(platform, org["id"]) is not None

    assert _delete(platform, org["id"]).status_code == 200
    assert _listed(platform, org["id"]) is None
    assert _delete(platform, org["id"]).status_code == 404
    # L'invitation en attente ne fonctionne plus et aucun compte n'est créé
    r = platform.post(f"{API}/auth/invitations/accept",
                      json={"token": token, "full_name": "X", "password": "Une-Phrase-De-Passe-77"})
    assert r.status_code == 400, r.text
    assert admin_conn.execute("SELECT count(*) FROM users WHERE email = 'invite@example.com'").fetchone()[0] == 0
    # Création, suspension et suppression restent journalisées
    actions = {a for (a,) in admin_conn.execute("SELECT action FROM audit_logs WHERE object_id = %s", (org["id"],))}
    assert {"organization.created", "organization.suspended", "organization.deleted"} <= actions
    log = next(x for x in platform.get(f"{API}/admin/audit-logs").json() if x["action"] == "organization.deleted")
    assert log["detail"]["name"] == "À supprimer"


@pytest.mark.parametrize("content", ["asset", "archived_asset", "service", "report", "member"])
def test_delete_refused_when_not_empty(platform, world, admin_conn, content):
    org = _create(platform)
    _suspend(platform, org["id"])
    new, oid = uuid.uuid4(), org["id"]
    from uniaudit_api.db import new_session
    from uniaudit_api.deps import now
    from uniaudit_api.models import Asset, Membership, Report, Service

    db = new_session(platform=True)
    db.add({
        "asset": lambda: Asset(id=new, organization_id=oid, type="website", name="s", address="https://s.example"),
        "archived_asset": lambda: Asset(id=new, organization_id=oid, type="website", name="s",
                                        address="https://s.example", archived_at=now()),
        "service": lambda: Service(id=new, organization_id=oid, name="s"),
        "report": lambda: Report(id=new, organization_id=oid, type="executive", title="r", period_start=now(),
                                 period_end=now(), file_path="r.pdf", sha256="0" * 64),
        "member": lambda: Membership(id=new, organization_id=oid, user_id=world.users["reader_a"]["id"], role="reader"),
    }[content]())
    db.commit()
    db.close()
    assert _listed(platform, oid)["deletable"] is False
    r = _delete(platform, oid)
    assert r.status_code == 409 and r.json()["error"] == "not_deletable", r.text
    assert _listed(platform, oid) is not None
    admin_conn.execute("DELETE FROM organizations WHERE id = %s", (oid,))


def test_delete_reserved_to_platform_admin(client, world, admin_conn):
    login(client, world, "admin_a")
    r = _delete(client, world.orgs["a"], "PME Alpha")
    assert r.status_code == 403
    assert admin_conn.execute("SELECT count(*) FROM organizations WHERE id = %s", (world.orgs["a"],)).fetchone()[0] == 1


def test_delete_requires_csrf_token(platform):
    org = _create(platform)
    _suspend(platform, org["id"])
    platform.headers.pop("X-CSRF-Token")
    assert _delete(platform, org["id"]).status_code == 403

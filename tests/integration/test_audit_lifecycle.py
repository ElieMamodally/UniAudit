"""Cycle complet : validation de propriété → audits → écarts/tickets → clôture → rapports/exports."""
from __future__ import annotations

import io
import json
import zipfile

import pytest
from conftest import login
from fakes import install_fake_site, install_fake_tls
from sqlalchemy import select

pytestmark = pytest.mark.db


@pytest.fixture()
def site(client, world):
    login(client, world, "admin_a")
    a = client.post("/api/v1/assets", json={"type": "website", "name": "Site vitrine", "address": "https://site.test",
                                            "criticality": 4, "params": {"login_url": "/login"}}).json()
    s = client.post("/api/v1/services", json={"name": "Vente en ligne", "criticality": 5,
                                              "tags": ["internet_exposed", "payment"]}).json()
    client.post(f"/api/v1/services/{s['id']}/assets", json={"asset_id": a["id"], "role": "frontend"})
    r = client.post(f"/api/v1/assets/{a['id']}/ownership", json={"method": "dns_txt"})
    assert r.status_code == 201
    token_value = r.json()["instructions"]["value"]
    from uniaudit_api.db import new_session
    from uniaudit_api.models import OwnershipValidation
    from uniaudit_api.services import ownership

    db = new_session(org_id=world.orgs["a"])
    v = db.get(OwnershipValidation, __import__("uuid").UUID(r.json()["id"]))
    assert not ownership.verify(db, v, token_candidates=["uniaudit-verification=faux"])
    assert ownership.verify(db, v, token_candidates=[token_value])
    db.commit()
    db.close()
    return a, s


def _run(client, asset_id):
    r = client.post("/api/v1/audits", json={"asset_ids": [asset_id]})
    assert r.status_code == 202, r.text
    run = client.get(f"/api/v1/audits/{r.json()['id']}").json()
    assert run["status"] in ("completed", "partial"), run
    return run


def test_full_lifecycle(client, world, site, monkeypatch, admin_conn):
    asset, service = site
    install_fake_site(monkeypatch, good=False)
    install_fake_tls(monkeypatch, good=False)
    for _ in range(7):
        run = _run(client, asset["id"])
    assert run["progress"]["done"] == run["progress"]["total"] > 0

    findings = client.get(f"/api/v1/findings?asset_id={asset['id']}").json()["items"]
    assert findings and all(f["state"] == "persistent" for f in findings)
    tickets = admin_conn.execute("select finding_id, count(*) from tickets group by finding_id having count(*) > 1")
    assert tickets.fetchall() == []  # 7 exécutions : aucun ticket en double
    ids = {f["control"] for f in findings}
    assert {"WEB-01", "WEB-05", "WEB-07"} <= ids

    f = client.get(f"/api/v1/findings/{findings[0]['id']}").json()
    for part in ("situation", "criterion", "risk", "recommendation"):
        assert f["constat"][part], part
    assert f["evidence"]["sha256"] and len(f["events"]) == 7

    corr = client.get("/api/v1/correlations").json()
    assert any(c["rule"] == "COR-03" for c in corr)  # WEB-05 sur un service de paiement

    dash = client.get("/api/v1/dashboard").json()
    svc = next(s for s in dash["services"] if s["id"] == service["id"])
    assert svc["score"]["value"] is not None and svc["score"]["value"] <= 70  # plafond écart critique

    # Correction côté cible : 1 run → à vérifier ; 2 runs → clos
    install_fake_site(monkeypatch, good=True)
    install_fake_tls(monkeypatch, good=True)
    _run(client, asset["id"])
    states = {x["control"]: x["state"] for x in client.get(f"/api/v1/findings?asset_id={asset['id']}").json()["items"]}
    assert states.get("WEB-01") == "to_verify"
    _run(client, asset["id"])
    after = client.get(f"/api/v1/findings?asset_id={asset['id']}&include_closed=true").json()["items"]
    assert next(x for x in after if x["control"] == "WEB-01")["state"] == "closed"

    # Régression : l'écart est rouvert sur la même fiche (historique conservé)
    install_fake_site(monkeypatch, good=False)
    _run(client, asset["id"])
    again = client.get(f"/api/v1/findings?asset_id={asset['id']}").json()["items"]
    web01 = next(x for x in again if x["control"] == "WEB-01")
    assert web01["state"] == "reopened" and web01["reopen_count"] == 1

    # Exports : CSV et archive de preuves dont les empreintes se vérifient
    csv_body = client.get("/api/v1/exports/results.csv").text
    assert "WEB-01" in csv_body and "preuve_sha256" in csv_body
    z = zipfile.ZipFile(io.BytesIO(client.get("/api/v1/exports/evidence.zip").content))
    manifest = json.loads(z.read("manifest.json"))
    assert manifest["count"] > 0 and all(e["integrity_ok"] for e in manifest["entries"])
    import hashlib

    e0 = manifest["entries"][0]
    assert hashlib.sha256(z.read(e0["file"])).hexdigest() == e0["sha256"]


def test_tech_lead_sees_only_assigned(client, world, site, monkeypatch):
    asset, _ = site
    install_fake_site(monkeypatch, good=False)
    install_fake_tls(monkeypatch, good=False)
    _run(client, asset["id"])
    items = client.get("/api/v1/findings").json()["items"]
    target = items[0]
    r = client.post(f"/api/v1/findings/{target['id']}/assign", json={"assignee_id": str(world.users["tech_a"]["id"])})
    assert r.status_code == 200
    tech = type(client)(client.app, base_url="https://testserver")
    login(tech, world, "tech_a")
    visible = tech.get("/api/v1/findings").json()["items"]
    assert [x["id"] for x in visible] == [target["id"]]
    other = next(x for x in items if x["id"] != target["id"])
    assert tech.get(f"/api/v1/findings/{other['id']}").status_code == 404


def test_report_rendering(client, world, site, monkeypatch):
    asset, _ = site
    install_fake_site(monkeypatch, good=False)
    install_fake_tls(monkeypatch, good=False)
    _run(client, asset["id"])
    from datetime import timedelta

    from uniaudit_api.db import new_session
    from uniaudit_api.deps import now
    from uniaudit_api.models import Organization
    from uniaudit_api.services import reports

    db = new_session(org_id=world.orgs["a"])
    org = db.get(Organization, world.orgs["a"])
    data = reports.gather(db, org, now() - timedelta(days=1), now() + timedelta(minutes=1))
    for kind in reports.TYPES:
        html = reports.render_html(kind, data)
        assert org.name in html and "Périmètre, couverture et limites" in html
    try:
        pdf = reports.html_to_pdf(reports.render_html("executive", data))
    except OSError as exc:  # WeasyPrint sans Pango (poste Windows sans GTK)
        pytest.skip(f"WeasyPrint indisponible : {exc}")
    finally:
        db.close()
    assert pdf.startswith(b"%PDF")


def test_scheduled_dispatch_skips_unvalidated(world, client):
    from datetime import timedelta

    from uniaudit_api.db import new_session
    from uniaudit_api.deps import now
    from uniaudit_api.models import AuditRun, Schedule
    from uniaudit_worker.tasks import dispatch_due_schedules

    login(client, world, "admin_b")
    client.post("/api/v1/assets", json={"type": "website", "name": "nv-b", "address": "nv.b.example.test"})
    r = client.post("/api/v1/schedules", json={"name": "hebdo", "cron": "0 2 * * 1"})
    assert r.status_code == 201
    assert client.post("/api/v1/schedules", json={"name": "trop", "cron": "* * * * *"}).status_code == 422
    db = new_session(org_id=world.orgs["b"])
    db.execute(Schedule.__table__.update().values(next_run_at=now() - timedelta(minutes=1)))
    db.commit()
    before = db.scalar(select(__import__("sqlalchemy").func.count()).select_from(AuditRun))
    db.close()
    dispatch_due_schedules()
    db = new_session(org_id=world.orgs["b"])
    after = db.scalar(select(__import__("sqlalchemy").func.count()).select_from(AuditRun))
    db.close()
    assert after == before  # aucune cible validée : aucun audit lancé


def test_queue_failure_does_not_block_target(client, world, site, monkeypatch):
    """File indisponible : 503, audit en échec, et la cible reste auditable ensuite."""
    from uniaudit_worker.tasks import run_audit

    asset, _ = site
    with monkeypatch.context() as m:
        def down(*a, **k):
            raise ConnectionError("redis injoignable")

        m.setattr(run_audit, "delay", down)
        r = client.post("/api/v1/audits", json={"asset_ids": [asset["id"]]})
        assert r.status_code == 503 and r.json()["error"] == "queue_unavailable"
    last = client.get("/api/v1/audits").json()["items"][0]
    assert last["status"] == "failed" and last["finished_at"]
    install_fake_site(monkeypatch, good=True)
    install_fake_tls(monkeypatch, good=True)
    _run(client, asset["id"])

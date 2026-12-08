"""Données de démonstration : 2 organisations (PME, e-commerce), un compte par rôle,
services, actifs et — avec --simulate — un historique d'audits sur des cibles simulées.

    python scripts/seed_demo.py [--simulate] [--password MOT_DE_PASSE]

Les comptes privilégiés configurent leur double authentification à la première connexion.
Les actifs de démonstration utilisent des domaines réservés (*.example) : leur propriété est
marquée « validée » directement en base, ce qui n'est possible que par ce script.
"""
from __future__ import annotations

import argparse
import secrets
import sys
import uuid
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "unit"))

from sqlalchemy import select  # noqa: E402
from uniaudit_api.db import new_session  # noqa: E402
from uniaudit_api.deps import now  # noqa: E402
from uniaudit_api.models import Asset, Membership, Organization, Service, ServiceAsset, User  # noqa: E402
from uniaudit_api.security import hash_password  # noqa: E402
from uniaudit_api.services.library_service import sync_definitions  # noqa: E402

ORGS = {
    "pme": {
        "name": "Cabinet Durand Conseil", "profile": "pme",
        "services": [("Site vitrine", 3, ["internet_exposed"]), ("Extranet clients", 4, ["internet_exposed", "personal_data"])],
        "assets": [("Serveur web", "server", "srv-web.durand.example", 4, "Debian 12", [0, 1], "hosting"),
                   ("Site vitrine", "website", "https://www.durand.example", 3, "WordPress", [0], "frontend"),
                   ("Extranet", "application", "https://extranet.durand.example", 4, "Django", [1], "frontend")],
    },
    "ecommerce": {
        "name": "Boutique Atlas", "profile": "ecommerce",
        "services": [("Boutique en ligne", 5, ["internet_exposed", "payment", "personal_data"])],
        "assets": [("Boutique", "website", "https://shop.atlas.example", 5, "PrestaShop", [0], "frontend"),
                   ("Serveur boutique", "server", "srv-shop.atlas.example", 5, "Ubuntu 24.04", [0], "hosting")],
    },
}
ROLES = ["org_admin", "auditor", "tech_lead", "reader", "external_auditor"]


def seed(password: str) -> dict[str, uuid.UUID]:
    db = new_session(platform=True)
    sync_definitions(db)
    pwd = hash_password(password)
    admin = db.scalar(select(User).where(User.email == "plateforme@uniaudit.example"))
    if admin is None:
        db.add(User(email="plateforme@uniaudit.example", full_name="Administrateur plateforme", password_hash=pwd,
                    is_platform_admin=True))
    out = {}
    for key, spec in ORGS.items():
        org = db.scalar(select(Organization).where(Organization.name == spec["name"]))
        if org is None:
            org = Organization(name=spec["name"], sector=key, profile_code=spec["profile"],
                               alert_emails=[f"securite@{key}.example"])
            db.add(org)
            db.flush()
            services = []
            for name, crit, tags in spec["services"]:
                s = Service(organization_id=org.id, name=name, criticality=crit, tags=tags)
                db.add(s)
                services.append(s)
            db.flush()
            for name, typ, addr, crit, tech, svc_idx, role in spec["assets"]:
                a = Asset(organization_id=org.id, type=typ, name=name, address=addr, criticality=crit, technology=tech,
                          environment="lab", ownership_status="validated",
                          ownership_expires_at=now() + timedelta(days=365),
                          ownership_domain=addr.split("://")[-1].split("/")[0],
                          params={"login_url": "/login"} if typ != "server" else {"allowed_ports": [22, 80, 443]})
                db.add(a)
                db.flush()
                for i in svc_idx:
                    db.add(ServiceAsset(service_id=services[i].id, asset_id=a.id, organization_id=org.id, role=role))
        for role in ROLES:
            email = f"{role.replace('_', '.')}@{key}.example"
            u = db.scalar(select(User).where(User.email == email))
            if u is None:
                u = User(email=email, full_name=f"{role} {key}", password_hash=pwd)
                db.add(u)
                db.flush()
            if db.scalar(select(Membership).where(Membership.user_id == u.id, Membership.organization_id == org.id)) is None:
                db.add(Membership(user_id=u.id, organization_id=org.id, role=role,
                                  expires_at=now() + timedelta(days=30) if role == "external_auditor" else None))
        out[key] = org.id
    db.commit()
    db.close()
    return out


def simulate(org_ids: dict[str, uuid.UUID], runs: int = 4) -> None:
    """Rejoue plusieurs audits sur des cibles simulées (aucun trafic réseau) : la première moitié
    sur une configuration défaillante, la seconde après « correction » partielle."""
    import pytest
    from fakes import install_fake_site, install_fake_ssh, install_fake_tls
    from test_controls_mvp import LINUX_CASES
    from uniaudit_api.models import TargetCredential
    from uniaudit_api.security import encrypt_secret
    from uniaudit_api.services import audit_service

    linux_good = [r for good, _ in LINUX_CASES.values() for r in good]
    linux_bad = [r for _, bad in LINUX_CASES.values() for r in bad]
    for org_id in org_ids.values():  # accès SSH fictif pour les serveurs simulés
        db = new_session(org_id=org_id)
        for a in db.scalars(select(Asset).where(Asset.organization_id == org_id, Asset.type == "server")):
            a.params = {**(a.params or {}), "allowed_sudoers": ["alice"], "backup_marker_path": "/var/backups/last_ok"}
            if db.scalar(select(TargetCredential).where(TargetCredential.asset_id == a.id)) is None:
                db.add(TargetCredential(organization_id=org_id, asset_id=a.id, access_level="ssh_readonly",
                                        secret_enc=encrypt_secret({"username": "audit", "mode": "fake"}),
                                        label="audit (simulation)"))
        db.commit()
        db.close()

    mp = pytest.MonkeyPatch()
    try:
        for i in range(runs):
            good = i >= runs // 2
            install_fake_site(mp, good=good)
            install_fake_tls(mp, good=good and i < runs - 1)  # le certificat finit par se dégrader
            install_fake_ssh(mp, linux_good if good else linux_bad)
            for org_id in org_ids.values():
                db = new_session(org_id=org_id)
                org = db.get(Organization, org_id)
                ids = list(db.scalars(select(Asset.id).where(Asset.organization_id == org_id)))
                run = audit_service.create_run(db, org, ids, "manual")
                db.commit()
                audit_service.execute_run(db, run.id)
                db.close()
            print(f"  audit simulé {i + 1}/{runs} ({'corrigé' if good else 'défaillant'})")
    finally:
        mp.undo()


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--password", default=None, help="mot de passe commun des comptes de démonstration")
    p.add_argument("--simulate", action="store_true", help="créer un historique d'audits simulés")
    a = p.parse_args()
    password = a.password or "Demo-" + secrets.token_urlsafe(9)
    ids = seed(password)
    if a.simulate:
        simulate(ids)
    print("\nComptes de démonstration (mot de passe commun) :", password)
    print("  plateforme@uniaudit.example (administrateur plateforme)")
    for key in ORGS:
        for role in ROLES:
            print(f"  {role.replace('_', '.')}@{key}.example")
    print("Les administrateurs et auditeurs configurent la double authentification à la première connexion.")


if __name__ == "__main__":
    main()

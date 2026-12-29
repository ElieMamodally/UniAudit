"""/organizations : administration plateforme, paramètres et membres d'une organisation."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import set_context
from ..deps import Auth, Ctx, journal, now, problem, require, require_platform_admin
from ..models import (
    Asset,
    AuditLog,
    AuditRun,
    Evidence,
    Finding,
    Membership,
    OneTimeToken,
    Organization,
    Report,
    Service,
    User,
)
from ..rbac import ROLE_LABELS_FR, ROLES
from ..security import new_token, token_hash
from ..services.library_service import get_library, sync_definitions, thresholds_for
from ..services.notifications import send_email

router = APIRouter(tags=["organizations"])


def org_dict(o: Organization) -> dict:
    lib = get_library()
    thresholds, cap = thresholds_for(o)
    p = lib.profiles.get(o.profile_code)
    return {"id": str(o.id), "name": o.name, "sector": o.sector, "profile": o.profile_code,
            "profile_title": p.title if p else o.profile_code,
            "frameworks": [lib.frameworks[f].title for f in (p.frameworks if p else []) if f in lib.frameworks],
            "thresholds": thresholds, "critical_cap": cap, "thresholds_override": o.thresholds,
            "retention_days": o.retention_days, "status": o.status, "alert_emails": o.alert_emails or [],
            "scan_window": o.scan_window, "created_at": o.created_at.isoformat() if o.created_at else None}


# --- Plateforme --------------------------------------------------------------
def _deletion_blockers(db: Session, org: Organization) -> list[str]:
    """Raisons d'interdire la suppression : seule une organisation suspendue et vide peut disparaître."""
    out = [] if org.status == "suspended" else ["organisation active"]
    if db.scalar(select(Membership.id).where(Membership.organization_id == org.id,
                                             Membership.revoked_at.is_(None)).limit(1)):
        out.append("membres")
    for model, label in ((Asset, "actifs"), (Service, "services"), (AuditRun, "audits"), (Finding, "écarts"),
                         (Evidence, "preuves"), (Report, "rapports")):
        if db.scalar(select(model.id).where(model.organization_id == org.id).limit(1)):
            out.append(label)
    return out


class OrgCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    sector: str = Field(default="pme", max_length=50)
    profile: Literal["pme", "ecommerce"] = "pme"
    admin_email: EmailStr | None = None


@router.get("/admin/organizations")
def list_all(auth: Auth = Depends(require_platform_admin)):
    orgs = auth.db.scalars(select(Organization).order_by(Organization.name))
    out = []
    for o in orgs:
        d = org_dict(o)
        d["members"] = auth.db.scalar(select(func.count()).select_from(Membership)
                                      .where(Membership.organization_id == o.id, Membership.revoked_at.is_(None)))
        d["deletable"] = not _deletion_blockers(auth.db, o)
        out.append(d)
    return out


@router.post("/admin/organizations", status_code=201)
def create_org(body: OrgCreate, auth: Auth = Depends(require_platform_admin)):
    o = Organization(name=body.name, sector=body.sector, profile_code=body.profile)
    auth.db.add(o)
    auth.db.flush()
    invitation = None
    if body.admin_email:
        invitation = _invite(auth.db, o, body.admin_email, "org_admin")
    journal(auth.db, o.id, auth.user.id, "organization.created", "organization", o.id,
            {"profile": body.profile, "admin": body.admin_email})
    return {**org_dict(o), "invitation_link": invitation}


class OrgStatus(BaseModel):
    status: Literal["active", "suspended"]


@router.patch("/admin/organizations/{org_id}")
def set_status(org_id: uuid.UUID, body: OrgStatus, auth: Auth = Depends(require_platform_admin)):
    o = auth.db.get(Organization, org_id)
    if o is None:
        raise problem(404, "introuvable")
    o.status = body.status
    journal(auth.db, o.id, auth.user.id, f"organization.{body.status}", "organization", o.id)
    return org_dict(o)


class OrgDelete(BaseModel):
    confirm_name: str = Field(max_length=200)


@router.post("/admin/organizations/{org_id}/delete")
def delete_org(org_id: uuid.UUID, body: OrgDelete, request: Request, auth: Auth = Depends(require_platform_admin)):
    # Verrou : une adhésion ou un actif créé en parallèle attend, puis échoue sur la clé étrangère
    o = auth.db.scalar(select(Organization).where(Organization.id == org_id).with_for_update())
    if o is None:
        raise problem(404, "introuvable")
    blockers = _deletion_blockers(auth.db, o)
    if blockers:
        raise problem(409, "suppression impossible, seule une organisation suspendue et vide peut être supprimée : "
                      + ", ".join(blockers), "not_deletable")
    if body.confirm_name.strip() != o.name.strip():
        raise problem(400, "le nom saisi ne correspond pas à l'organisation", "name_mismatch")
    # Sans clé étrangère vers l'organisation : les invitations en attente doivent être retirées explicitement
    auth.db.execute(delete(OneTimeToken).where(OneTimeToken.organization_id == o.id))
    auth.db.execute(delete(Organization).where(Organization.id == o.id))
    # Journal de la plateforme (organization_id nul) : la trace survit à l'organisation
    journal(auth.db, None, auth.user.id, "organization.deleted", "organization", org_id, {"name": o.name}, request)
    return {"deleted": True}


@router.post("/admin/library/sync")
def sync_library(auth: Auth = Depends(require_platform_admin)):
    from ..services.library_service import reload_library

    lib = reload_library()
    added = sync_definitions(auth.db)
    journal(auth.db, None, auth.user.id, "library.synced", None, None, {"new_versions": added})
    return {"controls": len(lib.controls), "new_versions": added, "warnings": lib.warnings}


@router.get("/admin/audit-logs")
def platform_logs(auth: Auth = Depends(require_platform_admin), limit: int = 200):
    rows = auth.db.scalars(select(AuditLog).where(AuditLog.organization_id.is_(None))
                           .order_by(AuditLog.id.desc()).limit(min(limit, 1000)))
    return [log_dict(r) for r in rows]


def log_dict(r: AuditLog) -> dict:
    return {"id": r.id, "action": r.action, "object_type": r.object_type, "object_id": r.object_id,
            "user_id": str(r.user_id) if r.user_id else None, "detail": r.detail, "ip": r.ip_pseudo,
            "created_at": r.created_at.isoformat()}


# --- Organisation active -------------------------------------------------------
@router.get("/organizations/current")
def current(ctx: Ctx = Depends(require("org.read"))):
    o = ctx.org
    return {**org_dict(o), "my_role": ctx.role, "my_role_label": ROLE_LABELS_FR[ctx.role]}


class OrgSettings(BaseModel):
    thresholds: dict[Literal["green", "orange"], float] | None = None
    retention_days: int | None = Field(default=None, ge=30, le=3650)
    alert_emails: list[EmailStr] | None = None
    scan_window: dict[str, str] | None = None


@router.patch("/organizations/current")
def update_settings(body: OrgSettings, ctx: Ctx = Depends(require("org.manage"))):
    o = ctx.org
    changes = body.model_dump(exclude_none=True, mode="json")
    if "thresholds" in changes:
        t = changes["thresholds"]
        if not (0 < t.get("orange", 60) < t.get("green", 85) <= 100):
            raise problem(400, "seuils incohérents : 0 < orange < vert ≤ 100")
    for k, v in changes.items():
        setattr(o, k, v)
    ctx.log("organization.settings_updated", "organization", o.id, changes)
    return org_dict(o)


# --- Membres -------------------------------------------------------------------
@router.get("/organizations/current/members")
def members(ctx: Ctx = Depends(require("members.read"))):
    rows = ctx.db.scalars(select(Membership).where(Membership.organization_id == ctx.org_id)
                          .order_by(Membership.created_at))
    return [{"id": str(m.id), "user_id": str(m.user_id), "email": m.user.email, "full_name": m.user.full_name,
             "role": m.role, "role_label": ROLE_LABELS_FR[m.role], "mfa_enabled": m.user.mfa_enabled,
             "expires_at": m.expires_at.isoformat() if m.expires_at else None,
             "revoked": m.revoked_at is not None} for m in rows]


class InviteIn(BaseModel):
    email: EmailStr
    role: Literal["org_admin", "auditor", "tech_lead", "reader", "external_auditor"]
    expires_in_days: int | None = Field(default=None, ge=1, le=365)


def _invite(db: Session, org: Organization, email: str, role: str, membership_expires: datetime | None = None
            ) -> str | None:
    """Crée l'invitation et l'envoie. Le lien n'est renvoyé que si l'e-mail n'est pas parti."""
    token = new_token()
    db.add(OneTimeToken(purpose="invitation", token_hash=token_hash(token), organization_id=org.id, email=email,
                        role=role, membership_expires_at=membership_expires, expires_at=now() + timedelta(days=7)))
    link = f"{get_settings().public_url}/invitation#token={token}"
    sent = send_email([email], f"[UniAudit] Invitation – {org.name}".replace("\n", " ").replace("\r", " "),
                      f"Vous êtes invité(e) à rejoindre {org.name} ({ROLE_LABELS_FR[role]}).\n"
                      f"Lien valable 7 jours : {link}")
    return None if sent else link


@router.post("/organizations/current/members", status_code=201)
def invite(body: InviteIn, ctx: Ctx = Depends(require("org.manage"))):
    if body.role == "external_auditor" and not body.expires_in_days:
        raise problem(400, "un accès auditeur externe doit avoir une durée limitée")
    org = ctx.org
    existing = ctx.db.scalar(select(User).where(func.lower(User.email) == body.email.lower()))
    expires = now() + timedelta(days=body.expires_in_days) if body.expires_in_days else None
    if existing is not None:
        m = ctx.db.scalar(select(Membership).where(Membership.user_id == existing.id,
                                                   Membership.organization_id == ctx.org_id))
        if m is None:
            ctx.db.add(Membership(user_id=existing.id, organization_id=ctx.org_id, role=body.role, expires_at=expires))
        else:
            m.role, m.expires_at, m.revoked_at = body.role, expires, None
        ctx.log("member.added", "user", existing.id, {"role": body.role, "expires_at": str(expires)})
        return {"added": True}
    link = _invite(ctx.db, org, body.email, body.role, expires)
    ctx.log("member.invited", "invitation", None, {"email": body.email, "role": body.role})
    return {"invited": True, "invitation_link": link}


class MemberUpdate(BaseModel):
    role: Literal["org_admin", "auditor", "tech_lead", "reader", "external_auditor"] | None = None
    expires_at: datetime | None = None
    revoke: bool = False


@router.patch("/organizations/current/members/{membership_id}")
def update_member(membership_id: uuid.UUID, body: MemberUpdate, ctx: Ctx = Depends(require("org.manage"))):
    m = ctx.db.get(Membership, membership_id)
    if m is None or m.organization_id != ctx.org_id:
        raise problem(404, "introuvable")
    if m.user_id == ctx.user.id and (body.revoke or (body.role and body.role != "org_admin")):
        raise problem(400, "vous ne pouvez pas retirer vos propres droits d'administration")
    if body.role:
        m.role = body.role
    if body.expires_at is not None:
        m.expires_at = body.expires_at
    if body.revoke:
        m.revoked_at = now()
    ctx.log("member.updated", "membership", m.id, body.model_dump(mode="json", exclude_none=True))
    return {"ok": True}


@router.get("/organizations/current/audit-logs")
def org_logs(ctx: Ctx = Depends(require("audit_logs.read")), limit: int = 200, action: str | None = None):
    q = select(AuditLog).where(AuditLog.organization_id == ctx.org_id)
    if action:
        q = q.where(AuditLog.action.like(f"{action}%"))
    return [log_dict(r) for r in ctx.db.scalars(q.order_by(AuditLog.id.desc()).limit(min(limit, 1000)))]


ROLES_PUBLIC = ROLES
set_context_ = set_context

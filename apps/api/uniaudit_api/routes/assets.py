"""/assets, /services, /ownership, /credentials (CDC F-03, F-04, F-05)."""
from __future__ import annotations

import re
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select

from ..deps import Ctx, get_or_404, now, problem, require
from ..models import Asset, OwnershipValidation, Service, ServiceAsset, TargetCredential
from ..security import encrypt_secret
from ..services import ownership
from ..services.scoring_service import latest_results

router = APIRouter(tags=["assets"])

ADDRESS_RE = re.compile(r"^(https?://)?[A-Za-z0-9.-]{1,253}(:\d{1,5})?(/[^\s]*)?$")
ALLOWED_PARAMS = {"allowed_ports", "allowed_sudoers", "inactive_days", "inactive_accounts_allowed",
                  "backup_marker_path", "app_log_path", "login_url", "known_username", "idle_wait_s",
                  "allow_invalid_certificate", "tls_port", "pseudonymization_salt"}


def asset_dict(a: Asset, services: list[dict] | None = None, score: Any = None) -> dict:
    return {"id": str(a.id), "type": a.type, "target": a.engine_target, "name": a.name, "address": a.address,
            "technology": a.technology, "criticality": a.criticality, "owner": a.owner, "environment": a.environment,
            "params": a.params or {}, "ownership_status": a.ownership_status,
            "ownership_expires_at": a.ownership_expires_at.isoformat() if a.ownership_expires_at else None,
            "ssh_host_fingerprint": a.ssh_host_fingerprint, "archived": a.archived_at is not None,
            "services": services or [], "score": score}


class AssetIn(BaseModel):
    type: Literal["server", "website", "application"]
    name: str = Field(min_length=1, max_length=200)
    address: str = Field(max_length=500)
    technology: str = Field(default="", max_length=100)
    criticality: int = Field(default=3, ge=1, le=5)
    owner: str = Field(default="", max_length=200)
    environment: Literal["production", "preproduction", "test", "lab"] = "production"
    params: dict[str, Any] = Field(default_factory=dict)

    @field_validator("address")
    @classmethod
    def _addr(cls, v: str) -> str:
        v = v.strip()
        if not ADDRESS_RE.match(v):
            raise ValueError("adresse invalide (nom d'hôte, IP ou URL http/https)")
        return v

    @field_validator("params")
    @classmethod
    def _params(cls, v: dict[str, Any]) -> dict[str, Any]:
        unknown = set(v) - ALLOWED_PARAMS
        if unknown:
            raise ValueError(f"paramètres inconnus : {', '.join(sorted(unknown))}")
        return v


class AssetPatch(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    address: str | None = Field(default=None, max_length=500)
    technology: str | None = Field(default=None, max_length=100)
    criticality: int | None = Field(default=None, ge=1, le=5)
    owner: str | None = Field(default=None, max_length=200)
    environment: Literal["production", "preproduction", "test", "lab"] | None = None
    params: dict[str, Any] | None = None
    archived: bool | None = None

    _addr = field_validator("address")(lambda cls, v: AssetIn._addr(v) if v else v)
    _params = field_validator("params")(lambda cls, v: AssetIn._params(v) if v is not None else v)


@router.get("/assets")
def list_assets(ctx: Ctx = Depends(require("assets.read")), type: str | None = None,
                include_archived: bool = False):
    q = select(Asset).where(Asset.organization_id == ctx.org_id)
    if type:
        q = q.where(Asset.type == type)
    if not include_archived:
        q = q.where(Asset.archived_at.is_(None))
    links = ctx.db.execute(select(ServiceAsset, Service).join(Service, Service.id == ServiceAsset.service_id)
                           .where(ServiceAsset.organization_id == ctx.org_id)).all()
    by_asset: dict[uuid.UUID, list[dict]] = {}
    for link, s in links:
        by_asset.setdefault(link.asset_id, []).append({"id": str(s.id), "name": s.name, "role": link.role})
    from ..models import ScoreSnapshot

    scores = {}
    for snap in ctx.db.scalars(select(ScoreSnapshot).where(ScoreSnapshot.organization_id == ctx.org_id,
                                                           ScoreSnapshot.scope == "asset")
                               .order_by(ScoreSnapshot.scope_id, ScoreSnapshot.computed_at.desc())
                               .distinct(ScoreSnapshot.scope_id)):
        scores[snap.scope_id] = {"value": snap.value, "band": snap.band, "verified": snap.verified,
                                 "applicable": snap.applicable}
    return [asset_dict(a, by_asset.get(a.id), scores.get(a.id)) for a in ctx.db.scalars(q.order_by(Asset.name))]


@router.post("/assets", status_code=201)
def create_asset(body: AssetIn, ctx: Ctx = Depends(require("assets.write"))):
    a = Asset(organization_id=ctx.org_id, **body.model_dump())
    ctx.db.add(a)
    ctx.db.flush()
    ctx.log("asset.created", "asset", a.id, body.model_dump())
    return asset_dict(a)


@router.get("/assets/{asset_id}")
def get_asset(asset_id: uuid.UUID, ctx: Ctx = Depends(require("assets.read"))):
    a = get_or_404(ctx.db, Asset, asset_id, ctx.org_id)
    creds = ctx.db.scalars(select(TargetCredential).where(TargetCredential.asset_id == a.id,
                                                          TargetCredential.revoked_at.is_(None)))
    last = ownership.latest(ctx.db, a)
    results = latest_results(ctx.db, a.id) if ctx.can("results.read") else {}
    return {**asset_dict(a),
            "access_levels": ["external"] if a.engine_target == "web" else [],
            "credentials": [cred_dict(c) for c in creds],
            "ownership": validation_dict(last) if last else None,
            "results": [{"control": r.control_code, "status": r.status, "checked_at": r.checked_at.isoformat(),
                         "message": r.message, "id": str(r.id)} for r in sorted(results.values(),
                                                                                key=lambda r: r.control_code)]}


@router.patch("/assets/{asset_id}")
def update_asset(asset_id: uuid.UUID, body: AssetPatch, ctx: Ctx = Depends(require("assets.write"))):
    a = get_or_404(ctx.db, Asset, asset_id, ctx.org_id)
    changes = body.model_dump(exclude_none=True)
    archived = changes.pop("archived", None)
    before = {k: getattr(a, k) for k in changes}
    old_domain = ownership.asset_domain(a)
    for k, v in changes.items():
        setattr(a, k, v)
    if "address" in changes and ownership.asset_domain(a) != old_domain:
        ownership.invalidate_on_address_change(ctx.db, a)  # revalidation obligatoire
    if archived is not None:
        a.archived_at = now() if archived else None
    ctx.log("asset.updated", "asset", a.id, {"before": before, "after": changes, "archived": archived})
    return asset_dict(a)


# --- Services --------------------------------------------------------------------
class ServiceIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    criticality: int = Field(default=3, ge=1, le=5)
    tags: list[Literal["internet_exposed", "payment", "personal_data"]] = Field(default_factory=list)


@router.get("/services")
def list_services(ctx: Ctx = Depends(require("assets.read"))):
    from ..models import ScoreSnapshot

    out = []
    for s in ctx.db.scalars(select(Service).where(Service.organization_id == ctx.org_id,
                                                  Service.archived_at.is_(None)).order_by(Service.name)):
        links = ctx.db.execute(select(ServiceAsset, Asset).join(Asset, Asset.id == ServiceAsset.asset_id)
                               .where(ServiceAsset.service_id == s.id)).all()
        snap = ctx.db.scalar(select(ScoreSnapshot).where(ScoreSnapshot.scope == "service",
                                                         ScoreSnapshot.scope_id == s.id)
                             .order_by(ScoreSnapshot.computed_at.desc()).limit(1))
        out.append({"id": str(s.id), "name": s.name, "description": s.description, "criticality": s.criticality,
                    "tags": s.tags or [],
                    "assets": [{"id": str(a.id), "name": a.name, "type": a.type, "role": link.role}
                               for link, a in links],
                    "score": {"value": snap.value, "band": snap.band, "capped": snap.capped,
                              "verified": snap.verified, "applicable": snap.applicable} if snap else None})
    return out


@router.post("/services", status_code=201)
def create_service(body: ServiceIn, ctx: Ctx = Depends(require("assets.write"))):
    s = Service(organization_id=ctx.org_id, **body.model_dump())
    ctx.db.add(s)
    ctx.db.flush()
    ctx.log("service.created", "service", s.id, body.model_dump())
    return {"id": str(s.id), **body.model_dump()}


@router.patch("/services/{service_id}")
def update_service(service_id: uuid.UUID, body: ServiceIn, ctx: Ctx = Depends(require("assets.write"))):
    s = get_or_404(ctx.db, Service, service_id, ctx.org_id)
    for k, v in body.model_dump().items():
        setattr(s, k, v)
    ctx.log("service.updated", "service", s.id, body.model_dump())
    return {"id": str(s.id), **body.model_dump()}


class LinkIn(BaseModel):
    asset_id: uuid.UUID
    role: Literal["frontend", "hosting", "database"] = "frontend"


@router.post("/services/{service_id}/assets", status_code=201)
def link(service_id: uuid.UUID, body: LinkIn, ctx: Ctx = Depends(require("assets.write"))):
    s = get_or_404(ctx.db, Service, service_id, ctx.org_id)
    a = get_or_404(ctx.db, Asset, body.asset_id, ctx.org_id)
    existing = ctx.db.get(ServiceAsset, (s.id, a.id))
    if existing:
        existing.role = body.role
    else:
        ctx.db.add(ServiceAsset(service_id=s.id, asset_id=a.id, organization_id=ctx.org_id, role=body.role))
    ctx.log("service.asset_linked", "service", s.id, {"asset": str(a.id), "role": body.role})
    return {"ok": True}


@router.delete("/services/{service_id}/assets/{asset_id}")
def unlink(service_id: uuid.UUID, asset_id: uuid.UUID, ctx: Ctx = Depends(require("assets.write"))):
    s = get_or_404(ctx.db, Service, service_id, ctx.org_id)
    link_row = ctx.db.get(ServiceAsset, (s.id, asset_id))
    if link_row is None:
        raise problem(404, "lien introuvable")
    ctx.db.delete(link_row)
    ctx.log("service.asset_unlinked", "service", s.id, {"asset": str(asset_id)})
    return {"ok": True}


# --- Validation de propriété -------------------------------------------------------
def validation_dict(v: OwnershipValidation) -> dict:
    return {"id": str(v.id), "method": v.method, "domain": v.domain, "token_hint": v.token_hint,
            "created_at": v.created_at.isoformat() if v.created_at else None,
            "token_expires_at": v.token_expires_at.isoformat(),
            "validated_at": v.validated_at.isoformat() if v.validated_at else None,
            "valid_until": v.valid_until.isoformat() if v.valid_until else None, "last_error": v.last_error}


class OwnershipIn(BaseModel):
    method: Literal["dns_txt", "http_file"]


@router.post("/assets/{asset_id}/ownership", status_code=201)
def initiate_ownership(asset_id: uuid.UUID, body: OwnershipIn, ctx: Ctx = Depends(require("ownership.manage"))):
    a = get_or_404(ctx.db, Asset, asset_id, ctx.org_id)
    v, instructions = ownership.initiate(ctx.db, a, body.method, ctx.user.id)
    ctx.db.flush()
    ctx.log("ownership.initiated", "asset", a.id, {"method": body.method, "domain": v.domain})
    # Le jeton n'est montré qu'une fois ; seule son empreinte est conservée
    return {**validation_dict(v), "instructions": instructions}


@router.post("/assets/{asset_id}/ownership/{validation_id}/verify")
def verify_ownership(asset_id: uuid.UUID, validation_id: uuid.UUID,
                     ctx: Ctx = Depends(require("ownership.manage"))):
    a = get_or_404(ctx.db, Asset, asset_id, ctx.org_id)
    v = get_or_404(ctx.db, OwnershipValidation, validation_id, ctx.org_id)
    if v.asset_id != a.id:
        raise problem(404, "introuvable")
    ok = ownership.verify(ctx.db, v, user_id=ctx.user.id)
    ctx.log("ownership.verified" if ok else "ownership.verification_failed", "asset", a.id,
            {"method": v.method, "error": v.last_error})
    return {"validated": ok, **validation_dict(v), "asset": asset_dict(a)}


# --- Accès aux cibles (secrets chiffrés, jamais renvoyés) --------------------------
def cred_dict(c: TargetCredential) -> dict:
    return {"id": str(c.id), "access_level": c.access_level, "label": c.label,
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "rotated_at": c.rotated_at.isoformat() if c.rotated_at else None,
            "last_check_ok": c.last_check_ok}


class SSHSecret(BaseModel):
    username: str = Field(max_length=64, pattern=r"^[a-z_][a-z0-9_.-]*$")
    port: int = Field(default=22, ge=1, le=65535)
    private_key: str | None = Field(default=None, max_length=20000)
    passphrase: str | None = Field(default=None, max_length=500)
    password: str | None = Field(default=None, max_length=500)


class TestAccountSecret(BaseModel):
    username: str = Field(max_length=320)
    password: str = Field(max_length=500)
    login_url: str = Field(max_length=500)
    protected_url: str = Field(max_length=500)
    logout_url: str | None = Field(default=None, max_length=500)
    logged_in_marker: str | None = Field(default=None, max_length=200)
    session_cookie: str | None = Field(default=None, max_length=100)
    username_field: str | None = Field(default=None, max_length=100)
    password_field: str | None = Field(default=None, max_length=100)


class CredentialIn(BaseModel):
    access_level: Literal["ssh_readonly", "test_account", "org_data"]
    secret: dict[str, Any]


@router.post("/assets/{asset_id}/credentials", status_code=201)
def store_credential(asset_id: uuid.UUID, body: CredentialIn, ctx: Ctx = Depends(require("credentials.manage"))):
    a = get_or_404(ctx.db, Asset, asset_id, ctx.org_id)
    if body.access_level == "ssh_readonly":
        if a.engine_target != "linux":
            raise problem(400, "accès SSH réservé aux serveurs")
        ssh = SSHSecret.model_validate(body.secret)
        if not (ssh.private_key or ssh.password):
            raise problem(400, "clé privée ou mot de passe requis")
        if ssh.username == "root":
            raise problem(400, "compte root refusé : utiliser un compte dédié en lecture seule")
        label = f"{ssh.username}@{a.address}:{ssh.port}"
        data = ssh.model_dump(exclude_none=True)
    elif body.access_level == "test_account":
        if a.engine_target != "web":
            raise problem(400, "compte de test réservé aux sites et applications")
        acc = TestAccountSecret.model_validate(body.secret)
        label = acc.username
        data = acc.model_dump(exclude_none=True)
    else:
        data = {k: v for k, v in body.secret.items() if isinstance(v, (bool, int, float, str))}
        label = f"{len(data)} indicateur(s)"
    for old in ctx.db.scalars(select(TargetCredential).where(TargetCredential.asset_id == a.id,
                                                             TargetCredential.access_level == body.access_level,
                                                             TargetCredential.revoked_at.is_(None))):
        old.revoked_at = now()  # rotation : l'ancien secret est révoqué
    c = TargetCredential(organization_id=ctx.org_id, asset_id=a.id, access_level=body.access_level,
                         secret_enc=encrypt_secret(data), label=label, created_by=ctx.user.id, rotated_at=now())
    ctx.db.add(c)
    ctx.db.flush()
    ctx.log("credential.stored", "asset", a.id, {"access_level": body.access_level, "label": label})
    return cred_dict(c)


@router.delete("/assets/{asset_id}/credentials/{cred_id}")
def revoke_credential(asset_id: uuid.UUID, cred_id: uuid.UUID, ctx: Ctx = Depends(require("credentials.manage"))):
    c = get_or_404(ctx.db, TargetCredential, cred_id, ctx.org_id)
    if c.asset_id != asset_id:
        raise problem(404, "introuvable")
    c.revoked_at = now()
    ctx.log("credential.revoked", "asset", asset_id, {"access_level": c.access_level})
    return {"ok": True}

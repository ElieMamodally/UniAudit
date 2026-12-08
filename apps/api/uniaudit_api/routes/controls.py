"""/controls : bibliothèque, détail, validation YAML, surcharges par organisation (CDC F-06)."""
from __future__ import annotations

import yaml
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from uniaudit_engine.connector import ACCESS_LABELS_FR, CHECKS, load_plugins
from uniaudit_engine.library import SEVERITY_FR, LibraryError, validate_control_yaml

from ..deps import Ctx, now, problem, require
from ..models import ControlDefinition, OrgControlOverride
from ..services.library_service import effective_controls, get_library

router = APIRouter(prefix="/controls", tags=["controls"])


def control_dict(e) -> dict:
    c = e.control
    lib = get_library()
    return {"id": c.id, "version": c.version, "title": c.title, "target": c.target,
            "access_level": c.access_level, "access_label": ACCESS_LABELS_FR.get(c.access_level, c.access_level),
            "severity": c.severity, "weight": e.weight, "default_weight": c.weight, "mvp": c.mvp,
            "enabled": e.enabled, "overridden": e.overridden, "justification": e.justification,
            "frameworks": [{"code": f, "title": lib.frameworks[f].title if f in lib.frameworks else f, "refs": refs}
                           for f, refs in c.frameworks.items()]}


@router.get("")
def list_controls(ctx: Ctx = Depends(require("controls.read"))):
    org = ctx.org
    return [control_dict(e) for e in effective_controls(ctx.db, org)]


@router.get("/{code}")
def get_control(code: str, ctx: Ctx = Depends(require("controls.read"))):
    org = ctx.org
    e = next((x for x in effective_controls(ctx.db, org) if x.control.id == code), None)
    if e is None:
        raise problem(404, "contrôle introuvable")
    c = e.control
    versions = ctx.db.scalars(select(ControlDefinition).where(ControlDefinition.code == code)
                              .order_by(ControlDefinition.version.desc()))
    return {**control_dict(e), "criterion": get_library().criterion(c), "risk": c.risk,
            "recommendation": c.recommendation, "remediation_hint": c.remediation_hint,
            "verification": c.verification.model_dump(mode="json"), "severity_label": SEVERITY_FR.get(
                {5: "critical", 4: "high", 3: "medium"}.get(c.severity, "low")),
            "versions": [{"version": v.version, "sha256": v.definition_sha256, "current": v.is_current,
                          "synced_at": v.synced_at.isoformat()} for v in versions]}


class OverrideIn(BaseModel):
    enabled: bool = True
    weight: int | None = Field(default=None, ge=1, le=10)
    justification: str | None = Field(default=None, max_length=2000)


@router.put("/{code}/override")
def set_override(code: str, body: OverrideIn, ctx: Ctx = Depends(require("controls.override"))):
    if code not in get_library().controls:
        raise problem(404, "contrôle introuvable")
    if (not body.enabled or body.weight is not None) and not (body.justification or "").strip():
        raise problem(400, "une justification est obligatoire pour désactiver un contrôle ou modifier son poids")
    o = ctx.db.scalar(select(OrgControlOverride).where(OrgControlOverride.organization_id == ctx.org_id,
                                                       OrgControlOverride.control_code == code))
    if o is None:
        o = OrgControlOverride(organization_id=ctx.org_id, control_code=code)
        ctx.db.add(o)
    o.enabled, o.weight, o.justification = body.enabled, body.weight, body.justification
    o.updated_by, o.updated_at = ctx.user.id, now()
    ctx.log("control.override", "control", code, body.model_dump())
    return {"ok": True}


@router.delete("/{code}/override")
def reset_override(code: str, ctx: Ctx = Depends(require("controls.override"))):
    o = ctx.db.scalar(select(OrgControlOverride).where(OrgControlOverride.organization_id == ctx.org_id,
                                                       OrgControlOverride.control_code == code))
    if o:
        ctx.db.delete(o)
        ctx.log("control.override_reset", "control", code)
    return {"ok": True}


class YamlIn(BaseModel):
    yaml: str = Field(max_length=50_000)


@router.post("/validate")
def validate_yaml(body: YamlIn, ctx: Ctx = Depends(require("controls.read"))):
    """Valide une fiche (schéma strict + existence du check nommé). Aucune exécution."""
    try:
        c = validate_control_yaml(body.yaml)
    except ValidationError as exc:
        return {"valid": False, "errors": [f"{'.'.join(str(x) for x in e['loc'])} : {e['msg']}" for e in exc.errors()]}
    except (LibraryError, yaml.YAMLError) as exc:
        return {"valid": False, "errors": [str(exc)]}
    load_plugins()
    key = (c.verification.connector, c.verification.check)
    if key not in CHECKS:
        return {"valid": False, "errors": [f"check inconnu : {key[0]}.{key[1]}"]}
    return {"valid": True, "errors": [], "control": {"id": c.id, "title": c.title, "version": c.version}}

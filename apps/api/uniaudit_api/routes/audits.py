"""/audits, /schedules, /results (CDC F-07, F-08)."""
from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime

from croniter import croniter
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from uniaudit_engine.result import STATUS_LABELS_FR, Status

from ..deps import Ctx, get_or_404, now, paginate, problem, require
from ..models import Asset, AuditRun, Evidence, Result, Schedule
from ..services import audit_service
from ..services.library_service import effective_controls
from ..services.ownership import is_authorized

router = APIRouter(tags=["audits"])
log = logging.getLogger("uniaudit.audit")


def run_dict(r: AuditRun) -> dict:
    return {"id": str(r.id), "trigger": r.trigger, "status": r.status, "asset_ids": r.asset_ids,
            "control_codes": r.control_codes, "progress": {"done": r.progress_done, "total": r.progress_total},
            "cancel_requested": r.cancel_requested, "error": r.error, "summary": r.summary,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "finished_at": r.finished_at.isoformat() if r.finished_at else None}


class RunIn(BaseModel):
    asset_ids: list[uuid.UUID] = Field(min_length=1, max_length=200)
    control_codes: list[str] | None = None


def enqueue(ctx: Ctx, run: AuditRun) -> None:
    """Met l'audit en file. Si la file est indisponible, l'audit est marqué en échec :
    resté « en attente », il bloquerait tout nouvel audit de ces cibles."""
    from uniaudit_worker.tasks import submit_audit

    try:
        submit_audit(str(run.id), str(ctx.org_id))
    except Exception as exc:
        log.exception("mise en file impossible pour l'audit %s", run.id)
        ctx.db.refresh(run)
        if run.status == "queued":
            run.status, run.error, run.finished_at = "failed", "file d'exécution indisponible", now()
            ctx.log("audit.enqueue_failed", "audit", run.id)
            ctx.db.commit()
            raise problem(503, "file d'exécution indisponible : réessayez dans quelques instants",
                          "queue_unavailable") from exc
        raise


@router.post("/audits", status_code=202)
def start(body: RunIn, ctx: Ctx = Depends(require("audits.run"))):
    org = ctx.org
    try:
        run = audit_service.create_run(ctx.db, org, body.asset_ids, "manual", ctx.user.id, body.control_codes)
    except audit_service.AuditRefused as exc:
        ctx.log("audit.refused", "audit", None, {"reason": str(exc)})
        ctx.db.commit()
        raise problem(409, str(exc), "audit_refused") from exc
    except audit_service.AuditConflict as exc:
        raise problem(409, str(exc), "audit_conflict") from exc
    ctx.log("audit.requested", "audit", run.id, {"assets": [str(a) for a in body.asset_ids]})
    ctx.db.commit()
    enqueue(ctx, run)
    ctx.db.refresh(run)
    return run_dict(run)


@router.post("/audits/dry-run")
def dry_run(body: RunIn, ctx: Ctx = Depends(require("audits.read"))):
    """Simulation : contrôles qui seraient exécutés, accès manquants, autorisation. Aucune requête."""
    org = ctx.org
    eff = [e for e in effective_controls(ctx.db, org) if e.enabled]
    out = []
    for aid in body.asset_ids:
        a = get_or_404(ctx.db, Asset, aid, ctx.org_id)
        target = audit_service.build_target(ctx.db, a)
        levels = set(target.available_levels())
        ok, why = is_authorized(a)
        planned = [e.control for e in eff if e.control.target == a.engine_target
                   and (not body.control_codes or e.control.id in body.control_codes)]
        out.append({"asset": a.name, "authorized": ok, "reason": why, "planned": len(planned),
                    "missing_access": sorted({c.access_level for c in planned} - levels),
                    "controls": [{"id": c.id, "access_level": c.access_level,
                                  "will_run": c.access_level in levels} for c in planned]})
    return out


@router.get("/audits")
def history(ctx: Ctx = Depends(require("audits.read")), page: int = 1, size: int = 50, status: str | None = None):
    off, lim = paginate(page, size)
    q = select(AuditRun).where(AuditRun.organization_id == ctx.org_id)
    if status:
        q = q.where(AuditRun.status == status)
    total = ctx.db.scalar(select(func.count()).select_from(q.subquery()))
    rows = ctx.db.scalars(q.order_by(AuditRun.created_at.desc()).offset(off).limit(lim))
    return {"items": [run_dict(r) for r in rows], "total": total, "page": page, "size": lim}


@router.get("/audits/{run_id}")
def get_run(run_id: uuid.UUID, ctx: Ctx = Depends(require("audits.read"))):
    r = get_or_404(ctx.db, AuditRun, run_id, ctx.org_id)
    names = {str(a.id): a.name for a in ctx.db.scalars(select(Asset).where(Asset.organization_id == ctx.org_id))}
    return {**run_dict(r), "asset_names": [names.get(a, a) for a in r.asset_ids]}


@router.post("/audits/{run_id}/cancel")
def cancel(run_id: uuid.UUID, ctx: Ctx = Depends(require("audits.run"))):
    r = get_or_404(ctx.db, AuditRun, run_id, ctx.org_id)
    if r.status not in ("queued", "running"):
        raise problem(409, "audit déjà terminé")
    r.cancel_requested = True
    if r.status == "queued":
        r.status, r.finished_at = "cancelled", now()
    ctx.log("audit.cancel_requested", "audit", r.id)
    return run_dict(r)


# --- Résultats --------------------------------------------------------------
def result_dict(r: Result, asset_name: str | None = None, evidence: Evidence | None = None) -> dict:
    d = {"id": str(r.id), "run_id": str(r.run_id), "asset_id": str(r.asset_id), "asset": asset_name,
         "control": r.control_code, "control_version": r.control_version, "status": r.status,
         "status_label": STATUS_LABELS_FR[Status(r.status)], "observed_value": r.observed_value, "method": r.method,
         "message": r.message, "access_level": r.access_level, "severity": r.severity, "weight": r.weight,
         "checked_at": r.checked_at.isoformat(), "duration_ms": r.duration_ms}
    if evidence is not None:
        d["evidence"] = {"id": str(evidence.id), "sha256": evidence.sha256, "legal_hold": evidence.legal_hold}
    return d


@router.get("/results")
def list_results(ctx: Ctx = Depends(require("results.read")), run_id: uuid.UUID | None = None,
                 asset_id: uuid.UUID | None = None, status: str | None = None, control: str | None = None,
                 page: int = 1, size: int = 100):
    off, lim = paginate(page, size)
    q = (select(Result, Asset.name, Evidence).join(Asset, Asset.id == Result.asset_id)
         .outerjoin(Evidence, Evidence.result_id == Result.id).where(Result.organization_id == ctx.org_id))
    if run_id:
        q = q.where(Result.run_id == run_id)
    if asset_id:
        q = q.where(Result.asset_id == asset_id)
    if status:
        q = q.where(Result.status == status)
    if control:
        q = q.where(Result.control_code == control)
    total = ctx.db.scalar(select(func.count()).select_from(q.subquery()))
    rows = ctx.db.execute(q.order_by(Result.checked_at.desc(), Result.control_code).offset(off).limit(lim))
    return {"items": [result_dict(r, n, e) for r, n, e in rows], "total": total, "page": page, "size": lim}


@router.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: uuid.UUID, ctx: Ctx = Depends(require("evidence.read"))):
    e = get_or_404(ctx.db, Evidence, evidence_id, ctx.org_id)
    from uniaudit_engine.result import sha256_hex

    return {"id": str(e.id), "result_id": str(e.result_id), "sha256": e.sha256, "content": e.content,
            "integrity_ok": sha256_hex(e.content) == e.sha256, "legal_hold": e.legal_hold,
            "created_at": e.created_at.isoformat()}


class HoldIn(BaseModel):
    legal_hold: bool


@router.put("/evidence/{evidence_id}/legal-hold")
def legal_hold(evidence_id: uuid.UUID, body: HoldIn, ctx: Ctx = Depends(require("evidence.legal_hold"))):
    e = get_or_404(ctx.db, Evidence, evidence_id, ctx.org_id)
    e.legal_hold = body.legal_hold
    ctx.log("evidence.legal_hold", "evidence", e.id, {"legal_hold": body.legal_hold})
    return {"ok": True}


# --- Planifications ----------------------------------------------------------------
class ScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    cron: str = Field(max_length=100)
    asset_ids: list[uuid.UUID] | None = None
    target_type: str | None = Field(default=None, pattern="^(linux|web)$")
    enabled: bool = True

    @field_validator("cron")
    @classmethod
    def _cron(cls, v: str) -> str:
        if not croniter.is_valid(v):
            raise ValueError("expression cron invalide (ex. « 0 2 * * 1 » = lundi 2 h UTC)")
        it = croniter(v, datetime.now(UTC))
        a, b = it.get_next(datetime), it.get_next(datetime)
        if (b - a).total_seconds() < 3600:
            raise ValueError("fréquence maximale : une exécution par heure")
        return v


def schedule_dict(s: Schedule) -> dict:
    return {"id": str(s.id), "name": s.name, "cron": s.cron, "asset_ids": s.asset_ids, "target_type": s.target_type,
            "enabled": s.enabled, "next_run_at": s.next_run_at.isoformat() if s.next_run_at else None,
            "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None}


@router.get("/schedules")
def list_schedules(ctx: Ctx = Depends(require("audits.read"))):
    return [schedule_dict(s) for s in ctx.db.scalars(select(Schedule).where(Schedule.organization_id == ctx.org_id)
                                                     .order_by(Schedule.name))]


@router.post("/schedules", status_code=201)
def create_schedule(body: ScheduleIn, ctx: Ctx = Depends(require("schedules.manage"))):
    s = Schedule(organization_id=ctx.org_id, name=body.name, cron=body.cron, target_type=body.target_type,
                 asset_ids=[str(a) for a in body.asset_ids] if body.asset_ids else None, enabled=body.enabled,
                 next_run_at=croniter(body.cron, now()).get_next(datetime), created_by=ctx.user.id)
    ctx.db.add(s)
    ctx.db.flush()
    ctx.log("schedule.created", "schedule", s.id, body.model_dump(mode="json"))
    return schedule_dict(s)


@router.put("/schedules/{schedule_id}")
def update_schedule(schedule_id: uuid.UUID, body: ScheduleIn, ctx: Ctx = Depends(require("schedules.manage"))):
    s = get_or_404(ctx.db, Schedule, schedule_id, ctx.org_id)
    s.name, s.cron, s.target_type, s.enabled = body.name, body.cron, body.target_type, body.enabled
    s.asset_ids = [str(a) for a in body.asset_ids] if body.asset_ids else None
    s.next_run_at = croniter(body.cron, now()).get_next(datetime)
    ctx.log("schedule.updated", "schedule", s.id, body.model_dump(mode="json"))
    return schedule_dict(s)


@router.delete("/schedules/{schedule_id}")
def delete_schedule(schedule_id: uuid.UUID, ctx: Ctx = Depends(require("schedules.manage"))):
    s = get_or_404(ctx.db, Schedule, schedule_id, ctx.org_id)
    ctx.db.delete(s)
    ctx.log("schedule.deleted", "schedule", schedule_id)
    return {"ok": True}

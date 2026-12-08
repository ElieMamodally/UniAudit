"""/reports, /dashboard, /exports (CDC F-11, F-12)."""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, File, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel
from sqlalchemy import func, select

from ..deps import Ctx, get_or_404, now, problem, require
from ..models import AuditRun, Correlation, Finding, Report, ScoreSnapshot, Service
from ..rbac import REPORT_TYPES_BY_ROLE
from ..services import exports
from ..services import reports as report_service
from ..services.library_service import thresholds_for
from ..services.scoring_service import compute

router = APIRouter(tags=["reports"])


def report_dict(r: Report) -> dict:
    return {"id": str(r.id), "type": r.type, "type_label": report_service.TYPES[r.type], "title": r.title,
            "period_start": r.period_start.isoformat(), "period_end": r.period_end.isoformat(),
            "sha256": r.sha256, "coverage": r.coverage, "created_at": r.created_at.isoformat()}


class ReportIn(BaseModel):
    type: Literal["executive", "technical", "audit", "external"]
    period_start: datetime | None = None
    period_end: datetime | None = None


def _period(start: datetime | None, end: datetime | None) -> tuple[datetime, datetime]:
    end = end or now()
    start = start or end - timedelta(days=90)
    if start >= end:
        raise problem(400, "période invalide")
    return start, end


@router.post("/reports", status_code=201)
def generate(body: ReportIn, ctx: Ctx = Depends(require("reports.generate"))):
    if body.type not in REPORT_TYPES_BY_ROLE.get(ctx.role, set()):
        raise problem(403, "ce type de rapport n'est pas accessible à votre rôle", "forbidden")
    start, end = _period(body.period_start, body.period_end)
    org = ctx.org
    rep = report_service.generate(ctx.db, org, body.type, start, end, ctx.user.id)
    ctx.db.flush()
    ctx.log("report.generated", "report", rep.id, {"type": body.type, "sha256": rep.sha256})
    return report_dict(rep)


@router.get("/reports")
def list_reports(ctx: Ctx = Depends(require("reports.read"))):
    allowed = REPORT_TYPES_BY_ROLE.get(ctx.role, set())
    rows = ctx.db.scalars(select(Report).where(Report.organization_id == ctx.org_id, Report.type.in_(allowed))
                          .order_by(Report.created_at.desc()).limit(200))
    return [report_dict(r) for r in rows]


@router.get("/reports/{report_id}/download")
def download(report_id: uuid.UUID, ctx: Ctx = Depends(require("reports.read"))):
    r = get_or_404(ctx.db, Report, report_id, ctx.org_id)
    if r.type not in REPORT_TYPES_BY_ROLE.get(ctx.role, set()):
        raise problem(404, "introuvable")
    if not report_service.verify_file(r):
        raise problem(409, "fichier absent ou altéré : empreinte SHA-256 différente", "integrity")
    ctx.log("report.downloaded", "report", r.id)
    return FileResponse(Path(r.file_path), media_type="application/pdf",
                        filename=f"uniaudit_{r.type}_{r.period_end:%Y%m%d}.pdf",
                        headers={"X-Content-SHA256": r.sha256})


@router.post("/reports/verify")
async def verify_upload(file: UploadFile = File(...), ctx: Ctx = Depends(require("reports.read"))):
    """Vérifie qu'un PDF reçu correspond bien à un rapport émis par la plateforme."""
    data = await file.read(30 * 1024 * 1024)
    digest = hashlib.sha256(data).hexdigest()
    r = ctx.db.scalar(select(Report).where(Report.organization_id == ctx.org_id, Report.sha256 == digest))
    return {"sha256": digest, "known": r is not None, "report": report_dict(r) if r else None}


# --- Tableau de bord ---------------------------------------------------------------
@router.get("/dashboard")
def dashboard(ctx: Ctx = Depends(require("dashboard.read"))):
    org = ctx.org
    thresholds, cap = thresholds_for(org)
    computed = compute(ctx.db, org, persist=False)
    from uniaudit_engine.scoring import band

    services = []
    for s in ctx.db.scalars(select(Service).where(Service.organization_id == org.id, Service.archived_at.is_(None))
                            .order_by(Service.criticality.desc(), Service.name)):
        sc = computed.services.get(s.id)
        services.append({"id": str(s.id), "name": s.name, "criticality": s.criticality, "tags": s.tags or [],
                         "score": sc.as_dict() if sc else None, "band": band(sc.value if sc else None, thresholds)})
    counts = dict(ctx.db.execute(select(Finding.priority, func.count()).where(Finding.organization_id == org.id,
                                                                            Finding.state != "closed")
                                 .group_by(Finding.priority)).all())
    states = dict(ctx.db.execute(select(Finding.state, func.count()).where(Finding.organization_id == org.id)
                                 .group_by(Finding.state)).all())
    trend = ctx.db.scalars(select(ScoreSnapshot).where(ScoreSnapshot.organization_id == org.id,
                                                       ScoreSnapshot.scope == "organization",
                                                       ScoreSnapshot.computed_at >= now() - timedelta(days=180))
                           .order_by(ScoreSnapshot.computed_at))
    last_run = ctx.db.scalar(select(AuditRun).where(AuditRun.organization_id == org.id)
                             .order_by(AuditRun.created_at.desc()).limit(1))
    corr = ctx.db.scalar(select(func.count()).select_from(Correlation).where(
        Correlation.organization_id == org.id, Correlation.state.in_(["active", "confirmed"])))
    top = list(ctx.db.scalars(select(Finding).where(Finding.organization_id == org.id, Finding.state != "closed")))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    top.sort(key=lambda f: (order[f.priority], -f.severity, f.opened_at))
    from ..models import Asset
    from .findings import finding_dict

    assets = {a.id: a for a in ctx.db.scalars(select(Asset).where(Asset.organization_id == org.id))}
    return {"score": computed.organization.as_dict(), "band": band(computed.organization.value, thresholds),
            "thresholds": thresholds, "critical_cap": cap, "services": services,
            "findings_by_priority": counts, "findings_by_state": states, "active_correlations": corr,
            "top_findings": [finding_dict(f, assets.get(f.asset_id), None) for f in top[:5]],
            "trend": [{"at": t.computed_at.isoformat(), "value": t.value, "coverage": t.coverage} for t in trend],
            "last_run": {"id": str(last_run.id), "status": last_run.status,
                         "at": (last_run.finished_at or last_run.created_at).isoformat()} if last_run else None,
            "assets": {"total": len(assets),
                       "unvalidated": sum(1 for a in assets.values() if a.ownership_status != "validated")}}


# --- Exports --------------------------------------------------------------------------
@router.get("/exports/results.csv")
def export_csv(ctx: Ctx = Depends(require("export.csv")), start: datetime | None = None, end: datetime | None = None):
    s, e = _period(start, end)
    org = ctx.org
    body = exports.results_csv(ctx.db, org, s, e)
    ctx.log("export.csv", "organization", org.id, {"start": s.isoformat(), "end": e.isoformat()})
    return Response("﻿" + body, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="uniaudit_resultats_{e:%Y%m%d}.csv"'})


@router.get("/exports/evidence.zip")
def export_evidence(ctx: Ctx = Depends(require("evidence.export")), start: datetime | None = None,
                    end: datetime | None = None, asset_id: uuid.UUID | None = None):
    s, e = _period(start, end)
    org = ctx.org
    data, manifest_hash = exports.evidence_archive(ctx.db, org, s, e, asset_id)
    ctx.log("export.evidence", "organization", org.id, {"manifest_sha256": manifest_hash})
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="uniaudit_preuves_{e:%Y%m%d}.zip"',
                             "X-Manifest-SHA256": manifest_hash})

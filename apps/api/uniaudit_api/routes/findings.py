"""/findings, /correlations : constats, assignation, commentaires, contre-vérification (CDC F-09, F-10)."""
from __future__ import annotations

import uuid
from datetime import date
from typing import Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from uniaudit_engine.library import SEVERITY_FR

from ..deps import Ctx, active_membership, get_or_404, now, paginate, problem, require
from ..models import (
    Asset,
    AuditRun,
    Correlation,
    Evidence,
    Finding,
    FindingEvent,
    Service,
    Ticket,
    TicketComment,
    User,
)
from ..services import audit_service
from ..services.findings import PRIORITY_ORDER, STATE_LABELS_FR
from ..services.library_service import get_library

router = APIRouter(tags=["findings"])


def _scope(ctx: Ctx, q):
    """Le responsable technique ne voit que les écarts qui lui sont assignés (CDC §5.2)."""
    if ctx.role == "tech_lead":
        q = q.join(Ticket, Ticket.finding_id == Finding.id).where(Ticket.assignee_id == ctx.user.id)
    return q


def finding_dict(f: Finding, asset: Asset | None, ticket: Ticket | None, users: dict | None = None) -> dict:
    c = get_library().controls.get(f.control_code)
    return {"id": str(f.id), "control": f.control_code, "title": c.title if c else f.control_code,
            "asset": {"id": str(f.asset_id), "name": asset.name if asset else None,
                      "address": asset.address if asset else None},
            "state": f.state, "state_label": STATE_LABELS_FR[f.state], "severity": f.severity,
            "priority": f.priority, "priority_label": SEVERITY_FR[f.priority],
            "opened_at": f.opened_at.isoformat(), "last_seen_at": f.last_seen_at.isoformat() if f.last_seen_at else None,
            "closed_at": f.closed_at.isoformat() if f.closed_at else None, "occurrences": f.occurrences,
            "reopen_count": f.reopen_count, "consecutive_compliant": f.consecutive_compliant,
            "ticket": {"number": ticket.number, "status": ticket.status,
                       "assignee_id": str(ticket.assignee_id) if ticket.assignee_id else None,
                       "assignee": (users or {}).get(ticket.assignee_id),
                       "due_date": ticket.due_date.isoformat() if ticket.due_date else None} if ticket else None,
            "validated": f.validated_by is not None}


@router.get("/findings")
def list_findings(ctx: Ctx = Depends(require("findings.read")), state: str | None = None,
                  priority: str | None = None, asset_id: uuid.UUID | None = None, include_closed: bool = False,
                  page: int = 1, size: int = 100):
    off, lim = paginate(page, size)
    q = _scope(ctx, select(Finding).where(Finding.organization_id == ctx.org_id))
    if state:
        q = q.where(Finding.state == state)
    elif not include_closed:
        q = q.where(Finding.state != "closed")
    if priority:
        q = q.where(Finding.priority == priority)
    if asset_id:
        q = q.where(Finding.asset_id == asset_id)
    total = ctx.db.scalar(select(func.count()).select_from(q.subquery()))
    rows = list(ctx.db.scalars(q.order_by(Finding.opened_at.desc()).offset(off).limit(lim)))
    rows.sort(key=lambda f: (-PRIORITY_ORDER.index(f.priority), -f.severity))
    assets = {a.id: a for a in ctx.db.scalars(select(Asset).where(Asset.organization_id == ctx.org_id))}
    tickets = {t.finding_id: t for t in ctx.db.scalars(select(Ticket).where(Ticket.organization_id == ctx.org_id))}
    users = _user_names(ctx)
    return {"items": [finding_dict(f, assets.get(f.asset_id), tickets.get(f.id), users) for f in rows],
            "total": total, "page": page, "size": lim}


def _user_names(ctx: Ctx) -> dict:
    from ..models import Membership

    rows = ctx.db.execute(select(User.id, User.full_name, User.email).join(Membership, Membership.user_id == User.id)
                          .where(Membership.organization_id == ctx.org_id))
    return {i: (n or e) for i, n, e in rows}


def _load(ctx: Ctx, finding_id: uuid.UUID) -> Finding:
    f = get_or_404(ctx.db, Finding, finding_id, ctx.org_id)
    if ctx.role == "tech_lead":
        t = ctx.db.scalar(select(Ticket).where(Ticket.finding_id == f.id))
        if t is None or t.assignee_id != ctx.user.id:
            raise problem(404, "introuvable", "not_found")
    return f


@router.get("/findings/{finding_id}")
def get_finding(finding_id: uuid.UUID, ctx: Ctx = Depends(require("findings.read"))):
    f = _load(ctx, finding_id)
    a = ctx.db.get(Asset, f.asset_id)
    t = ctx.db.scalar(select(Ticket).where(Ticket.finding_id == f.id))
    users = _user_names(ctx)
    events = ctx.db.scalars(select(FindingEvent).where(FindingEvent.finding_id == f.id)
                            .order_by(FindingEvent.created_at))
    comments: Any = ctx.db.scalars(select(TicketComment).where(TicketComment.ticket_id == t.id)
                              .order_by(TicketComment.created_at)) if t else []
    ev = ctx.db.scalar(select(Evidence).where(Evidence.result_id == f.last_result_id)) if f.last_result_id else None
    c = get_library().controls.get(f.control_code)
    return {**finding_dict(f, a, t, users),
            "constat": {"situation": f.situation, "criterion": f.criterion, "risk": f.risk,
                        "recommendation": f.recommendation, "auto_generated": f.auto_generated},
            "frameworks": c.frameworks if c else {},
            "evidence": {"id": str(ev.id), "sha256": ev.sha256} if ev else None,
            "events": [{"event": e.event, "from": e.from_state, "to": e.to_state, "comment": e.comment,
                        "user": users.get(e.user_id), "at": e.created_at.isoformat()} for e in events],
            "comments": [{"body": cm.body, "user": users.get(cm.user_id), "at": cm.created_at.isoformat()}
                         for cm in comments]}


class ConstatIn(BaseModel):
    situation: str | None = Field(default=None, max_length=5000)
    criterion: str | None = Field(default=None, max_length=5000)
    risk: str | None = Field(default=None, max_length=5000)
    recommendation: str | None = Field(default=None, max_length=5000)
    priority: Literal["low", "medium", "high", "critical"] | None = None
    validate_constat: bool = False


@router.patch("/findings/{finding_id}")
def qualify(finding_id: uuid.UUID, body: ConstatIn, ctx: Ctx = Depends(require("findings.qualify"))):
    """L'auditeur reformule et valide le constat ; la situation n'est alors plus réécrite automatiquement."""
    f = _load(ctx, finding_id)
    changes = body.model_dump(exclude_none=True, exclude={"validate_constat"})
    for k, v in changes.items():
        setattr(f, k, v)
    if changes.get("situation"):
        f.auto_generated = False
    if body.validate_constat:
        f.validated_by, f.validated_at = ctx.user.id, now()
    ctx.db.add(FindingEvent(organization_id=ctx.org_id, finding_id=f.id, event="qualified", from_state=f.state,
                            to_state=f.state, user_id=ctx.user.id, comment=", ".join(changes) or "validation"))
    ctx.log("finding.qualified", "finding", f.id, changes)
    return {"ok": True}


class AssignIn(BaseModel):
    assignee_id: uuid.UUID | None = None
    due_date: date | None = None


@router.post("/findings/{finding_id}/assign")
def assign(finding_id: uuid.UUID, body: AssignIn, ctx: Ctx = Depends(require("findings.assign"))):
    f = _load(ctx, finding_id)
    t = ctx.db.scalar(select(Ticket).where(Ticket.finding_id == f.id))
    if t is None:
        raise problem(409, "aucun ticket pour cet écart")
    if body.assignee_id and active_membership(ctx.db, body.assignee_id, ctx.org_id) is None:
        raise problem(400, "l'utilisateur n'est pas membre de l'organisation")
    t.assignee_id, t.due_date, t.updated_at = body.assignee_id, body.due_date, now()
    if t.status == "open" and body.assignee_id:
        t.status = "in_progress"
    ctx.log("finding.assigned", "finding", f.id, body.model_dump(mode="json"))
    return {"ok": True}


class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=5000)


@router.post("/findings/{finding_id}/comments", status_code=201)
def comment(finding_id: uuid.UUID, body: CommentIn, ctx: Ctx = Depends(require("findings.comment"))):
    f = _load(ctx, finding_id)
    t = ctx.db.scalar(select(Ticket).where(Ticket.finding_id == f.id))
    if t is None:
        raise problem(409, "aucun ticket pour cet écart")
    ctx.db.add(TicketComment(organization_id=ctx.org_id, ticket_id=t.id, user_id=ctx.user.id, body=body.body))
    t.updated_at = now()
    ctx.log("finding.commented", "finding", f.id)
    return {"ok": True}


class FixedIn(BaseModel):
    comment: str | None = Field(default=None, max_length=5000)


@router.post("/findings/{finding_id}/mark-fixed")
def mark_fixed(finding_id: uuid.UUID, body: FixedIn, ctx: Ctx = Depends(require("findings.comment"))):
    """Le responsable déclare la correction ; seule une contre-vérification pourra clore l'écart."""
    f = _load(ctx, finding_id)
    t = ctx.db.scalar(select(Ticket).where(Ticket.finding_id == f.id))
    if t:
        t.status, t.updated_at = "fixed", now()
    ctx.db.add(FindingEvent(organization_id=ctx.org_id, finding_id=f.id, event="declared_fixed", from_state=f.state,
                            to_state=f.state, user_id=ctx.user.id, comment=body.comment))
    ctx.log("finding.declared_fixed", "finding", f.id)
    return {"ok": True}


@router.post("/findings/{finding_id}/retest", status_code=202)
def retest(finding_id: uuid.UUID, ctx: Ctx = Depends(require("findings.retest"))):
    f = _load(ctx, finding_id)
    org = ctx.org
    try:
        run = audit_service.create_run(ctx.db, org, [f.asset_id], "retest", ctx.user.id, [f.control_code])
    except (audit_service.AuditRefused, audit_service.AuditConflict) as exc:
        raise problem(409, str(exc), "audit_refused") from exc
    f.retest_requested_at = now()
    ctx.log("finding.retest", "finding", f.id, {"run": str(run.id)})
    ctx.db.commit()
    from .audits import enqueue, run_dict

    enqueue(run.id, ctx.org_id)
    ctx.db.refresh(run)
    return run_dict(run)


# --- Corrélations ------------------------------------------------------------------
@router.get("/correlations")
def list_correlations(ctx: Ctx = Depends(require("findings.read")), include_resolved: bool = False):
    q = select(Correlation, Service.name).join(Service, Service.id == Correlation.service_id) \
        .where(Correlation.organization_id == ctx.org_id)
    if not include_resolved:
        q = q.where(Correlation.state != "resolved")
    return [{"id": str(c.id), "rule": c.rule_code, "title": c.title, "severity": c.severity,
             "severity_label": SEVERITY_FR[c.severity], "justification": c.justification, "service": name,
             "service_id": str(c.service_id), "finding_ids": c.finding_ids, "state": c.state,
             "detected_at": c.detected_at.isoformat(), "review_comment": c.review_comment}
            for c, name in ctx.db.execute(q.order_by(Correlation.detected_at.desc()))]


class ReviewIn(BaseModel):
    decision: Literal["confirmed", "contested"]
    comment: str = Field(min_length=3, max_length=2000)


@router.post("/correlations/{corr_id}/review")
def review(corr_id: uuid.UUID, body: ReviewIn, ctx: Ctx = Depends(require("findings.qualify"))):
    c = get_or_404(ctx.db, Correlation, corr_id, ctx.org_id)
    c.state, c.reviewed_by, c.review_comment = body.decision, ctx.user.id, body.comment
    ctx.log(f"correlation.{body.decision}", "correlation", c.id, {"comment": body.comment})
    return {"ok": True}


_unused = AuditRun

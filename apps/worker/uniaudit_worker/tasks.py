"""Tâches Celery. Chaque tâche ouvre sa session dans le contexte RLS de l'organisation concernée."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta

from croniter import croniter
from sqlalchemy import select, text
from uniaudit_api.config import get_settings
from uniaudit_api.db import new_session, set_context
from uniaudit_api.deps import journal, now
from uniaudit_api.models import Asset, AuditRun, Organization, Schedule
from uniaudit_api.services import audit_service

from .celery_app import celery

log = logging.getLogger("uniaudit.worker")


@celery.task(name="uniaudit.run_audit")
def run_audit(run_id: str, org_id: str) -> str:
    db = new_session(org_id=uuid.UUID(org_id))
    try:
        run = audit_service.execute_run(db, uuid.UUID(run_id))
        if run is not None:
            journal(db, run.organization_id, None, f"audit.{run.status}", "audit", run.id,
                    {"summary": {k: v for k, v in (run.summary or {}).items() if k != "assets"}})
            db.commit()
        return run.status if run else "missing"
    except Exception as exc:
        db.rollback()
        log.exception("audit %s en échec", run_id)
        failed = db.get(AuditRun, uuid.UUID(run_id))
        if failed is not None:
            failed.status, failed.error, failed.finished_at = "failed", exc.__class__.__name__, now()
            db.commit()
        raise
    finally:
        db.close()


def submit_audit(run_id: str, org_id: str) -> None:
    """Met un audit en file : Celery, ou pool intégré à l'API si UNIAUDIT_INLINE_WORKER."""
    if get_settings().inline_worker:
        from . import inline

        inline.submit(run_id, org_id)
    else:
        run_audit.delay(run_id, org_id)


def _org_ids() -> list[uuid.UUID]:
    db = new_session(platform=True)
    try:
        return list(db.scalars(select(Organization.id).where(Organization.status == "active")))
    finally:
        db.close()


@celery.task(name="uniaudit.dispatch_due_schedules")
def dispatch_due_schedules() -> int:
    launched = 0
    for org_id in _org_ids():
        db = new_session(org_id=org_id)
        try:
            org = db.get(Organization, org_id)
            if org is None:
                continue
            due = db.scalars(select(Schedule).where(Schedule.enabled, Schedule.next_run_at <= now())
                             .with_for_update(skip_locked=True))
            for s in due:
                s.last_run_at = now()
                s.next_run_at = croniter(s.cron, now()).get_next(datetime)
                q = select(Asset.id).where(Asset.archived_at.is_(None), Asset.ownership_status == "validated")
                if s.asset_ids:
                    q = q.where(Asset.id.in_([uuid.UUID(a) for a in s.asset_ids]))
                ids = list(db.scalars(q))
                if s.target_type:
                    ids = [i for i in ids if (x := db.get(Asset, i)) is not None and x.engine_target == s.target_type]
                try:
                    run = audit_service.create_run(db, org, ids, "scheduled", None, schedule_id=s.id)
                except (audit_service.AuditRefused, audit_service.AuditConflict) as exc:
                    journal(db, org_id, None, "schedule.skipped", "schedule", s.id, {"reason": str(exc)})
                    continue
                db.commit()
                submit_audit(str(run.id), str(org_id))
                launched += 1
            db.commit()
        finally:
            db.close()
    return launched


@celery.task(name="uniaudit.purge")
def purge() -> dict:
    """Purge selon la rétention de chaque organisation, via la fonction SECURITY DEFINER
    (les preuves sous conservation légale sont exclues)."""
    out = {}
    for org_id in _org_ids():
        db = new_session(org_id=org_id)
        try:
            org = db.get(Organization, org_id)
            if org is None:
                continue
            before = now() - timedelta(days=org.retention_days)
            n = db.execute(text("select uniaudit_purge(:o, :b)"), {"o": org_id, "b": before}).scalar()
            journal(db, org_id, None, "retention.purge", "organization", org_id,
                    {"before": before.isoformat(), "deleted": n})
            db.commit()
            out[str(org_id)] = n
        finally:
            db.close()
    return out


@celery.task(name="uniaudit.ownership_expiry")
def ownership_expiry() -> int:
    n = 0
    for org_id in _org_ids():
        db = new_session(org_id=org_id)
        try:
            for a in db.scalars(select(Asset).where(Asset.ownership_status == "validated",
                                                    Asset.ownership_expires_at <= now())):
                a.ownership_status = "expired"
                journal(db, org_id, None, "ownership.expired", "asset", a.id)
                n += 1
            db.commit()
        finally:
            db.close()
    return n


_unused = set_context

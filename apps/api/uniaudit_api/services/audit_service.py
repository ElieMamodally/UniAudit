"""Création et exécution des audits (CDC §4.2, F-07).

La propriété est contrôlée à la création (API) ET juste avant l'exécution (worker) :
une cible non validée ne reçoit aucune requête.
"""
from __future__ import annotations

import logging
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session
from uniaudit_engine.connector import ExecutionOptions, Target
from uniaudit_engine.runner import AuditCancelled, run_target

from ..config import get_settings
from ..deps import now
from ..models import Asset, AuditRun, Evidence, Finding, Organization, Result, Service, ServiceAsset, TargetCredential
from ..security import decrypt_secret
from . import correlation, findings, notifications, scoring_service
from .library_service import effective_controls, get_library
from .ownership import is_authorized

log = logging.getLogger("uniaudit.audit")


class AuditRefused(Exception):
    pass


class AuditConflict(Exception):
    pass


def create_run(db: Session, org: Organization, asset_ids: list[uuid.UUID], trigger: str, user_id=None,
               control_codes: list[str] | None = None, schedule_id=None) -> AuditRun:
    if not asset_ids:
        raise AuditRefused("aucun actif sélectionné")
    assets = list(db.scalars(select(Asset).where(Asset.id.in_(asset_ids), Asset.organization_id == org.id)))
    if len(assets) != len(set(asset_ids)):
        raise AuditRefused("actif introuvable")
    for a in assets:
        ok, why = is_authorized(a)
        if not ok:
            raise AuditRefused(f"{a.name} : {why} — aucun audit n'est lancé")
    busy = db.scalars(select(AuditRun).where(AuditRun.organization_id == org.id,
                                             AuditRun.status.in_(["queued", "running"]))).all()
    wanted = {str(i) for i in asset_ids}
    for r in busy:
        if wanted & set(r.asset_ids or []):
            raise AuditConflict("un audit est déjà en cours sur au moins une de ces cibles")
    run = AuditRun(organization_id=org.id, trigger=trigger, requested_by=user_id, schedule_id=schedule_id,
                   asset_ids=sorted(wanted), control_codes=control_codes, status="queued")
    db.add(run)
    db.flush()
    return run


def build_target(db: Session, asset: Asset) -> Target:
    access: dict[str, dict[str, Any]] = {}
    for c in db.scalars(select(TargetCredential).where(TargetCredential.asset_id == asset.id,
                                                       TargetCredential.revoked_at.is_(None))):
        secret = decrypt_secret(c.secret_enc)
        access[c.access_level] = secret if isinstance(secret, dict) else {"value": secret}
    if "ssh_readonly" in access:
        # Le mode « local » (auto-audit de la machine en CLI) n'est jamais accessible depuis la plateforme
        if access["ssh_readonly"].get("mode") == "local":
            access["ssh_readonly"].pop("mode")
        access["ssh_readonly"].pop("host_key_fingerprint", None)
        if asset.ssh_host_fingerprint:
            access["ssh_readonly"]["host_key_fingerprint"] = asset.ssh_host_fingerprint
    return Target(type=asset.engine_target, address=asset.address, access=access, params=dict(asset.params or {}),
                  name=asset.name)


def _options() -> ExecutionOptions:
    s = get_settings()
    return ExecutionOptions(request_delay_s=s.request_delay_s, allowed_cidrs=tuple(s.lab_allowed_cidrs),
                            max_login_attempts=min(s.max_login_attempts, 10))


def _other_run_active(db: Session, run: AuditRun, asset_id: uuid.UUID) -> bool:
    others = db.scalars(select(AuditRun).where(AuditRun.organization_id == run.organization_id,
                                               AuditRun.status == "running", AuditRun.id != run.id))
    return any(str(asset_id) in (o.asset_ids or []) for o in others)


def execute_run(db: Session, run_id: uuid.UUID) -> AuditRun | None:
    """À appeler dans une session dont le contexte RLS est l'organisation du run."""
    run = db.get(AuditRun, run_id)
    if run is None or run.status != "queued":
        return run
    org = db.get(Organization, run.organization_id)
    if org is None:
        return None
    run.status, run.started_at = "running", now()
    lib = get_library()
    eff = [e for e in effective_controls(db, org) if e.enabled]
    if run.control_codes:
        eff = [e for e in eff if e.control.id in run.control_codes]
    weights = {e.control.id: e.weight for e in eff}
    assets = [db.get(Asset, uuid.UUID(a)) for a in run.asset_ids]
    plan = {a.id: [e.control for e in eff if e.control.target == a.engine_target] for a in assets if a}
    run.progress_total = sum(len(v) for v in plan.values())
    db.commit()

    summary: dict[str, Any] = {"assets": {}, "refused": [], "counts": {}}
    new_findings: list[Finding] = []
    errors, cancelled = 0, False
    touched_services: set[uuid.UUID] = set()
    for asset in assets:
        if asset is None:
            continue
        ok, why = is_authorized(asset)  # second contrôle, au moment de l'exécution
        if not ok:
            summary["refused"].append({"asset": asset.name, "reason": why})
            continue
        if _other_run_active(db, run, asset.id):
            summary["refused"].append({"asset": asset.name, "reason": "audit concurrent sur cette cible"})
            continue
        target = build_target(db, asset)

        def progress(i, n, r):
            run.progress_done += 1
            db.commit()

        def cancel() -> bool:
            db.refresh(run, ["cancel_requested"])
            return run.cancel_requested

        try:
            results = run_target(target, plan[asset.id], lib, org.profile_code, weights=weights,
                                 options=_options(), on_progress=progress, should_cancel=cancel)
        except AuditCancelled:
            cancelled = True
            break
        counts: dict[str, int] = {}
        for r in results:
            counts[r.status.value] = counts.get(r.status.value, 0) + 1
            errors += r.status.value == "error"
            row = Result(id=uuid.uuid4(), organization_id=org.id, run_id=run.id, asset_id=asset.id,
                         control_code=r.control_id, control_version=r.control_version, status=r.status.value,
                         observed_value=r.observed_value, method=r.method, message=r.message,
                         access_level=r.access_level, severity=r.severity, weight=r.weight,
                         checked_at=r.checked_at, duration_ms=r.duration_ms)
            db.add(row)
            db.flush()
            doc = r.evidence_document()
            db.add(Evidence(organization_id=org.id, result_id=row.id, content=doc, sha256=r.evidence_sha256))
            f, transition = findings.apply_result(db, asset, lib.controls[r.control_id], row, r.evidence_sha256,
                                                  run.id)
            if f is not None and transition in ("detected", "reopened"):
                new_findings.append(f)
            fp = r.evidence.get("host_key_fingerprint") if isinstance(r.evidence, dict) else None
            if fp and not asset.ssh_host_fingerprint:
                asset.ssh_host_fingerprint = fp  # épinglage après le premier contact (TOFU)
        summary["assets"][asset.name] = counts
        touched_services.update(db.scalars(select(ServiceAsset.service_id)
                                           .where(ServiceAsset.asset_id == asset.id)))
        db.commit()

    correlations = []
    for sid in touched_services:
        svc = db.get(Service, sid)
        if svc:
            correlations += correlation.evaluate_service(db, svc)
    scoring_service.compute(db, org, run_id=run.id)
    summary["correlations"] = [c.rule_code for c in correlations]
    summary["new_findings"] = len(new_findings)
    run.summary = summary
    run.finished_at = now()
    if cancelled:
        run.status = "cancelled"
    elif summary["refused"] and not summary["assets"]:
        run.status = "failed"
        run.error = "; ".join(f"{x['asset']} : {x['reason']}" for x in summary["refused"])
    elif errors or summary["refused"]:
        run.status = "partial"
    else:
        run.status = "completed"
    db.commit()
    try:
        notifications.after_run(db, org, run, new_findings, correlations)
    except Exception:  # noqa: BLE001 - une alerte en échec ne remet pas en cause l'audit
        log.exception("notification impossible")
    return run

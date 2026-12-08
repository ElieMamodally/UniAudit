"""Cycle de vie des écarts (CDC §4.3), constats rédigés automatiquement et tickets internes.

ouvert → persistant → à vérifier → clos (2 exécutions conformes consécutives) ; rouvert si
l'écart réapparaît. Un seul écart actif par (actif, contrôle) : index unique partiel en base,
donc aucun ticket en double.
"""
from __future__ import annotations

import json
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session
from uniaudit_engine.connector import ACCESS_LABELS_FR
from uniaudit_engine.library import Control

from ..deps import now
from ..models import Asset, Finding, FindingEvent, Result, Ticket
from .library_service import get_library

PRIORITY_ORDER = ["low", "medium", "high", "critical"]
STATE_LABELS_FR = {"open": "Ouvert", "persistent": "Persistant", "to_verify": "À vérifier", "closed": "Clos",
                   "reopened": "Rouvert"}
CLOSE_AFTER = 2


def priority_for(severity: int) -> str:
    return "critical" if severity >= 5 else "high" if severity == 4 else "medium" if severity == 3 else "low"


def raise_priority(current: str, new: str) -> str:
    return max(current, new, key=PRIORITY_ORDER.index)


def _fmt(value: Any) -> str:
    if value is None or value == "":
        return "—"
    if isinstance(value, (list, dict)):
        text = json.dumps(value, ensure_ascii=False)
    else:
        text = str(value)
    return text if len(text) <= 300 else text[:297] + "…"


def write_situation(control: Control, asset: Asset, result: Result, evidence_hash: str) -> str:
    return (f"{control.title} : non conforme sur {asset.name} ({asset.address}). "
            f"Valeur relevée : {_fmt(result.observed_value)}. {result.message or ''} "
            f"Méthode : {result.method} (accès : {ACCESS_LABELS_FR.get(result.access_level, result.access_level)}). "
            f"Preuve SHA-256 {evidence_hash[:16]}… du {result.checked_at:%d/%m/%Y %H:%M} UTC.").replace("  ", " ")


def _event(db: Session, f: Finding, event: str, old: str | None, run_id=None, user_id=None, comment=None):
    db.add(FindingEvent(organization_id=f.organization_id, finding_id=f.id, event=event, from_state=old,
                        to_state=f.state, run_id=run_id, user_id=user_id, comment=comment))


def _ticket_for(db: Session, f: Finding, control: Control, asset: Asset) -> Ticket:
    t = db.scalar(select(Ticket).where(Ticket.finding_id == f.id))
    if t is None:
        n = (db.scalar(select(func.max(Ticket.number)).where(Ticket.organization_id == f.organization_id)) or 1000) + 1
        t = Ticket(organization_id=f.organization_id, number=n, finding_id=f.id, system="internal",
                   title=f"{control.id} – {control.title} ({asset.name})", status="open")
        db.add(t)
    return t


def apply_result(db: Session, asset: Asset, control: Control, result: Result, evidence_hash: str,
                 run_id: uuid.UUID) -> tuple[Finding | None, str | None]:
    """Met à jour l'écart correspondant à un résultat. Renvoie (écart, transition)."""
    if result.status not in ("compliant", "non_compliant"):
        return None, None  # non vérifiable / erreur / non applicable : l'état est conservé
    active = db.scalar(select(Finding).where(Finding.asset_id == asset.id, Finding.control_code == control.id,
                                             Finding.state != "closed").with_for_update())
    ts = result.checked_at
    if result.status == "non_compliant":
        if active is None:
            closed = db.scalar(select(Finding).where(Finding.asset_id == asset.id, Finding.control_code == control.id,
                                                     Finding.state == "closed")
                               .order_by(Finding.closed_at.desc()).limit(1))
            if closed is not None:  # réouverture : on conserve l'historique sur la même fiche
                old, f = closed.state, closed
                f.state, f.closed_at, f.resolved_at = "reopened", None, None
                f.reopen_count += 1
                f.consecutive_compliant = 0
                transition = "reopened"
            else:
                lib = get_library()
                f = Finding(id=uuid.uuid4(), organization_id=asset.organization_id, asset_id=asset.id,
                            control_code=control.id, state="open", severity=control.severity,
                            priority=priority_for(control.severity), opened_at=ts,
                            criterion=lib.criterion(control), risk=control.risk,
                            recommendation=control.recommendation + (
                                f"\nPiste : {control.remediation_hint}" if control.remediation_hint else ""))
                db.add(f)
                db.flush()
                old, transition = None, "detected"
            f.last_seen_at, f.last_result_id = ts, result.id
            if f.auto_generated:
                f.situation = write_situation(control, asset, result, evidence_hash)
            _event(db, f, transition, old, run_id)
            t = _ticket_for(db, f, control, asset)
            t.status, t.updated_at = "open", now()
            return f, transition
        old = active.state
        active.state = "persistent"
        active.consecutive_compliant = 0
        active.resolved_at = None
        active.occurrences += 1
        active.last_seen_at, active.last_result_id = ts, result.id
        if active.auto_generated:
            active.situation = write_situation(control, asset, result, evidence_hash)
        t = _ticket_for(db, active, control, asset)
        if t.status in ("to_verify", "fixed"):
            t.status = "open"
        t.updated_at = now()
        _event(db, active, "persisted" if old != "to_verify" else "regressed", old, run_id)
        return active, "persisted"

    # Résultat conforme
    if active is None:
        return None, None
    old = active.state
    active.consecutive_compliant += 1
    active.last_result_id = result.id
    t = _ticket_for(db, active, control, asset)
    if active.consecutive_compliant >= CLOSE_AFTER:
        active.state, active.closed_at = "closed", ts
        t.status = "closed"
        transition = "closed"
    else:
        active.state = "to_verify"
        active.resolved_at = ts
        t.status = "to_verify"
        transition = "to_verify"
    t.updated_at = now()
    _event(db, active, transition, old, run_id)
    return active, transition

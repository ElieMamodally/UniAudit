"""Corrélation des écarts par service (CDC F-09, §7.3).

Une règle se déclenche si tous les contrôles `all_of` (et au moins un `any_of`) ont un
écart actif sur les actifs du service, et si le service porte les étiquettes requises.
Elle augmente la priorité des écarts liés sans modifier le statut des contrôles.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..deps import now
from ..models import Correlation, Finding, Service, ServiceAsset
from .findings import raise_priority
from .library_service import get_library


def evaluate_service(db: Session, service: Service) -> list[Correlation]:
    lib = get_library()
    asset_ids = list(db.scalars(select(ServiceAsset.asset_id).where(ServiceAsset.service_id == service.id)))
    active = list(db.scalars(select(Finding).where(Finding.asset_id.in_(asset_ids), Finding.state != "closed"))) \
        if asset_ids else []
    by_control: dict[str, list[Finding]] = {}
    for f in active:
        by_control.setdefault(f.control_code, []).append(f)
    tags = set(service.tags or [])
    existing = {c.rule_code: c for c in db.scalars(select(Correlation).where(
        Correlation.service_id == service.id, Correlation.state != "resolved"))}
    triggered: list[Correlation] = []
    for rule in lib.rules:
        cond = rule.conditions
        ok = all(c in by_control for c in cond.all_of)
        if cond.any_of:
            ok = ok and any(c in by_control for c in cond.any_of)
        ok = ok and set(cond.service_tags) <= tags and bool(cond.all_of or cond.any_of)
        current = existing.get(rule.code)
        if ok:
            linked = [f for c in cond.all_of + cond.any_of for f in by_control.get(c, [])]
            for f in linked:
                f.priority = raise_priority(f.priority, rule.severity)
            if current is None:
                current = Correlation(organization_id=service.organization_id, service_id=service.id,
                                      rule_code=rule.code, title=rule.title, severity=rule.severity,
                                      justification=rule.justification)
                db.add(current)
            current.finding_ids = sorted(str(f.id) for f in linked)
            current.last_seen_at = now()
            triggered.append(current)
        elif current is not None:
            current.state, current.resolved_at = "resolved", now()
    return triggered


def has_critical_open(db: Session, service: Service) -> bool:
    """Plafond du score : écart de criticité 5 ouvert ou corrélation critique active."""
    asset_ids = list(db.scalars(select(ServiceAsset.asset_id).where(ServiceAsset.service_id == service.id)))
    if asset_ids and db.scalar(select(Finding.id).where(Finding.asset_id.in_(asset_ids), Finding.state != "closed",
                                                        Finding.severity >= 5).limit(1)):
        return True
    return db.scalar(select(Correlation.id).where(Correlation.service_id == service.id,
                                                  Correlation.state.in_(["active", "confirmed"]),
                                                  Correlation.severity == "critical").limit(1)) is not None

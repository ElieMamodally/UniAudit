"""Calcul et historisation des scores actif / service / organisation (CDC §7.2)."""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session
from uniaudit_engine.result import Status
from uniaudit_engine.scoring import Score, ScoreItem, asset_score, band, weighted_score

from ..models import Asset, Organization, Result, ScoreSnapshot, Service, ServiceAsset
from .correlation import has_critical_open
from .library_service import effective_controls, thresholds_for


def latest_results(db: Session, asset_id: uuid.UUID) -> dict[str, Result]:
    """Dernier résultat connu de chaque contrôle pour un actif."""
    rows = db.scalars(select(Result).where(Result.asset_id == asset_id)
                      .order_by(Result.control_code, Result.checked_at.desc())
                      .distinct(Result.control_code))
    return {r.control_code: r for r in rows}


@dataclass
class Computed:
    assets: dict[uuid.UUID, Score]
    services: dict[uuid.UUID, Score]
    organization: Score


def compute(db: Session, org: Organization, run_id: uuid.UUID | None = None, persist: bool = True) -> Computed:
    thresholds, cap = thresholds_for(org)
    enabled = {e.control.id: e.weight for e in effective_controls(db, org) if e.enabled}
    assets = list(db.scalars(select(Asset).where(Asset.organization_id == org.id, Asset.archived_at.is_(None))))
    asset_scores: dict[uuid.UUID, Score] = {}
    for a in assets:
        res = latest_results(db, a.id)
        items = [ScoreItem(Status(r.status), enabled[c]) for c, r in res.items() if c in enabled]
        if items:
            asset_scores[a.id] = asset_score(items)
    service_scores: dict[uuid.UUID, Score] = {}
    crit = {a.id: a.criticality for a in assets}
    for s in db.scalars(select(Service).where(Service.organization_id == org.id, Service.archived_at.is_(None))):
        ids = list(db.scalars(select(ServiceAsset.asset_id).where(ServiceAsset.service_id == s.id)))
        parts = [(asset_scores[i], crit.get(i, 3)) for i in ids if i in asset_scores]
        if parts:
            service_scores[s.id] = weighted_score(parts, critical_open=has_critical_open(db, s), cap=cap)
    svc_crit = {s.id: s.criticality for s in db.scalars(select(Service).where(Service.organization_id == org.id))}
    org_parts = [(sc, svc_crit.get(sid, 3)) for sid, sc in service_scores.items()]
    if not org_parts:  # organisation sans service : moyenne des actifs
        org_parts = [(sc, crit.get(aid, 3)) for aid, sc in asset_scores.items()]
    org_score = weighted_score(org_parts)
    if persist:
        for scope, mapping in (("asset", asset_scores), ("service", service_scores)):
            for sid, sc in mapping.items():
                db.add(_snapshot(org.id, scope, sid, sc, thresholds, run_id))
        db.add(_snapshot(org.id, "organization", org.id, org_score, thresholds, run_id))
    return Computed(asset_scores, service_scores, org_score)


def _snapshot(org_id, scope, scope_id, sc: Score, thresholds, run_id) -> ScoreSnapshot:
    return ScoreSnapshot(organization_id=org_id, scope=scope, scope_id=scope_id, run_id=run_id, value=sc.value,
                         verified=sc.verified, applicable=sc.applicable, coverage=sc.coverage, capped=sc.capped,
                         band=band(sc.value, thresholds))

"""Règles de calcul (CDC §7.2), fonctions pures réutilisées par la CLI et l'API."""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .result import SCORED_STATUSES, Status

DEFAULT_THRESHOLDS = {"green": 85.0, "orange": 60.0}
DEFAULT_CRITICAL_CAP = 70.0
CRITICAL_SEVERITY = 5


@dataclass(frozen=True)
class ScoreItem:
    status: Status
    weight: int


@dataclass
class Score:
    value: float | None  # None = « indisponible » (aucun contrôle vérifiable)
    verified: int  # contrôles conformes ou non conformes
    applicable: int  # contrôles prévus et applicables
    coverage: float | None  # verified / applicable
    capped: bool = False

    def as_dict(self) -> dict:
        return {"value": self.value, "verified": self.verified, "applicable": self.applicable,
                "coverage": self.coverage, "capped": self.capped}


def asset_score(items: Iterable[ScoreItem]) -> Score:
    items = list(items)
    scored = [i for i in items if i.status in SCORED_STATUSES]
    applicable = [i for i in items if i.status != Status.NOT_APPLICABLE]
    denominator = sum(i.weight for i in scored)
    value = None if denominator == 0 else round(
        100 * sum(i.weight for i in scored if i.status == Status.COMPLIANT) / denominator, 1)
    coverage = round(len(scored) / len(applicable), 4) if applicable else None
    return Score(value, len(scored), len(applicable), coverage)


def weighted_score(parts: Sequence[tuple[Score, float]], critical_open: bool = False,
                   cap: float = DEFAULT_CRITICAL_CAP) -> Score:
    """Moyenne pondérée (criticité métier) ; plafond si un écart critique est ouvert."""
    usable = [(s, w) for s, w in parts if s.value is not None and w > 0]
    verified = sum(s.verified for s, _ in parts)
    applicable = sum(s.applicable for s, _ in parts)
    coverage = round(verified / applicable, 4) if applicable else None
    if not usable:
        return Score(None, verified, applicable, coverage)
    value = round(sum((s.value or 0.0) * w for s, w in usable) / sum(w for _, w in usable), 1)
    capped = False
    if critical_open and value > cap:
        value, capped = cap, True
    return Score(value, verified, applicable, coverage, capped)


def band(value: float | None, thresholds: dict[str, float] | None = None) -> str:
    t = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    if value is None:
        return "unavailable"
    if value >= t["green"]:
        return "green"
    if value >= t["orange"]:
        return "orange"
    return "red"

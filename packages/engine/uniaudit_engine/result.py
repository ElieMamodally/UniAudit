"""Types de base du moteur : statuts, observations, résultats normalisés et preuves."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class Status(StrEnum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    NOT_APPLICABLE = "not_applicable"
    NOT_VERIFIABLE = "not_verifiable"
    ERROR = "error"


STATUS_LABELS_FR = {
    Status.COMPLIANT: "Conforme",
    Status.NON_COMPLIANT: "Non conforme",
    Status.NOT_APPLICABLE: "Non applicable",
    Status.NOT_VERIFIABLE: "Non vérifiable",
    Status.ERROR: "Erreur",
}

# Seuls ces statuts entrent dans le calcul du score (CDC §7.2)
SCORED_STATUSES = {Status.COMPLIANT, Status.NON_COMPLIANT}


class NotVerifiable(Exception):
    """Accès ou donnée manquants : le contrôle est affiché mais exclu du score."""


class NotApplicable(Exception):
    """Le contrôle ne concerne pas la cible (ex. aucun CMS détecté)."""


@dataclass
class Observation:
    """Ce qu'un check a relevé. Si `status` est absent, l'évaluateur compare
    `value` à `expected` (opérateurs déclaratifs du YAML)."""

    value: Any
    method: str
    evidence: dict[str, Any] = field(default_factory=dict)
    status: Status | None = None
    message: str | None = None


def utcnow() -> datetime:
    return datetime.now(UTC)


def canonical_json(data: Any) -> str:
    """Sérialisation déterministe : même contenu => même empreinte."""
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def sha256_hex(data: Any) -> str:
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = canonical_json(data).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass
class CheckResult:
    control_id: str
    control_version: int
    title: str
    status: Status
    severity: int
    weight: int
    access_level: str
    observed_value: Any = None
    method: str = ""
    message: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    checked_at: datetime = field(default_factory=utcnow)
    duration_ms: int = 0

    def evidence_document(self) -> dict[str, Any]:
        """Document de preuve complet ; c'est lui qui est haché et stocké."""
        return {
            "control_id": self.control_id,
            "control_version": self.control_version,
            "status": self.status.value,
            "observed_value": self.observed_value,
            "method": self.method,
            "message": self.message,
            "checked_at": self.checked_at.isoformat(),
            "content": self.evidence,
        }

    @property
    def evidence_sha256(self) -> str:
        return sha256_hex(self.evidence_document())

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "control_version": self.control_version,
            "title": self.title,
            "status": self.status.value,
            "severity": self.severity,
            "weight": self.weight,
            "access_level": self.access_level,
            "observed_value": self.observed_value,
            "method": self.method,
            "message": self.message,
            "checked_at": self.checked_at.isoformat(),
            "duration_ms": self.duration_ms,
            "evidence_sha256": self.evidence_sha256,
        }

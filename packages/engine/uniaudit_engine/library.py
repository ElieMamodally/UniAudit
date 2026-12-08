"""Chargement et validation stricte de la bibliothèque YAML (CDC §6.1, F-06).

Tout YAML invalide, tout connecteur ou check inconnu, toute clé inattendue est
rejeté. Les fiches ne contiennent aucune commande : seulement des références à
des checks codés et des valeurs attendues.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .connector import ACCESS_LEVELS, CHECKS, TARGET_TYPES, load_plugins
from .evaluator import validate_expected

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_FR = {"low": "Faible", "medium": "Moyenne", "high": "Élevée", "critical": "Critique"}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Verification(Strict):
    connector: str
    check: str
    expected: Any = None
    params: dict[str, Any] = Field(default_factory=dict)


class Control(Strict):
    id: str = Field(pattern=r"^(SRV|WEB|AUTH)-\d{2}$")
    version: int = Field(ge=1)
    title: str
    target: Literal["linux", "web"]
    access_level: str
    severity: int = Field(ge=1, le=5)
    weight: int = Field(ge=1, le=10)
    mvp: bool = False
    frameworks: dict[str, list[str]] = Field(default_factory=dict)
    verification: Verification
    criterion: str | None = None
    risk: str
    recommendation: str
    remediation_hint: str | None = None
    profiles: list[str] = Field(default_factory=list)

    @field_validator("frameworks", mode="before")
    @classmethod
    def _as_lists(cls, v: dict[str, Any]) -> dict[str, list[str]]:
        return {k: [str(x) for x in (val if isinstance(val, list) else [val])] for k, val in (v or {}).items()}

    @field_validator("access_level")
    @classmethod
    def _level(cls, v: str) -> str:
        if v not in ACCESS_LEVELS:
            raise ValueError(f"niveau d'accès inconnu : {v} (attendus : {ACCESS_LEVELS})")
        return v

    @model_validator(mode="after")
    def _check_exists(self) -> Control:
        key = (self.verification.connector, self.verification.check)
        spec = CHECKS.get(key)
        if spec is None:
            raise ValueError(f"{self.id} : check inconnu {key[0]}.{key[1]}")
        if self.target not in spec.targets:
            raise ValueError(f"{self.id} : le check {key[1]} ne s'applique pas à la cible {self.target}")
        if isinstance(self.verification.expected, dict) and not spec.custom_expected:
            validate_expected(self.verification.expected)
        return self


class Framework(Strict):
    code: str
    title: str
    version: str
    clauses: dict[str, str]

    @field_validator("clauses", mode="before")
    @classmethod
    def _keys(cls, v: dict[Any, str]) -> dict[str, str]:
        return {str(k): t for k, t in (v or {}).items()}


class Profile(Strict):
    code: str
    title: str
    description: str = ""
    frameworks: list[str] = Field(default_factory=list)
    thresholds: dict[str, float] = Field(default_factory=lambda: {"green": 85.0, "orange": 60.0})
    critical_cap: float = 70
    weights: dict[str, int] = Field(default_factory=dict)


class RuleConditions(Strict):
    all_of: list[str] = Field(default_factory=list)
    any_of: list[str] = Field(default_factory=list)
    service_tags: list[str] = Field(default_factory=list)


class CorrelationRule(Strict):
    code: str
    title: str
    conditions: RuleConditions
    severity: Severity
    justification: str


class Library(BaseModel):
    controls: dict[str, Control]
    frameworks: dict[str, Framework]
    profiles: dict[str, Profile]
    rules: list[CorrelationRule]
    warnings: list[str] = Field(default_factory=list)

    def profile_controls(self, profile: str) -> list[Control]:
        return [c for c in self.controls.values() if profile in c.profiles]

    def weight(self, control_id: str, profile: str | None = None) -> int:
        if profile and profile in self.profiles and control_id in self.profiles[profile].weights:
            return self.profiles[profile].weights[control_id]
        return self.controls[control_id].weight

    def criterion(self, control: Control) -> str:
        if control.criterion:
            return control.criterion
        parts = []
        for code, clauses in control.frameworks.items():
            fw = self.frameworks.get(code)
            for c in clauses:
                title = fw.clauses.get(c) if fw else None
                parts.append(f"{fw.title if fw else code} {c}" + (f" – {title}" if title else ""))
        return " ; ".join(parts) or control.title


def _read(path: Path) -> Any:
    with path.open(encoding="utf-8") as f:
        return yaml.safe_load(f)


class LibraryError(ValueError):
    pass


def load_library(root: str | Path) -> Library:
    load_plugins()
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError(f"bibliothèque introuvable : {root}")
    errors: list[str] = []
    controls: dict[str, Control] = {}
    for f in sorted((root / "controls").rglob("*.yaml")):
        try:
            c = Control.model_validate(_read(f))
        except Exception as exc:  # noqa: BLE001 - on agrège toutes les erreurs
            errors.append(f"{f.name} : {exc}")
            continue
        if f.stem != c.id:
            errors.append(f"{f.name} : le nom du fichier doit être {c.id}.yaml")
        if c.id in controls:
            errors.append(f"{f.name} : identifiant en double {c.id}")
        controls[c.id] = c
    frameworks = {fw.code: fw for fw in (Framework.model_validate(_read(f))
                                         for f in sorted((root / "frameworks").glob("*.yaml")))}
    profiles = {p.code: p for p in (Profile.model_validate(_read(f))
                                    for f in sorted((root / "profiles").glob("*.yaml")))}
    rules: list[CorrelationRule] = []
    for f in sorted((root / "correlation_rules").glob("*.yaml")):
        rules += [CorrelationRule.model_validate(r) for r in (_read(f) or {}).get("rules", [])]

    warnings: list[str] = []
    for c in controls.values():
        for p in c.profiles:
            if p not in profiles:
                errors.append(f"{c.id} : profil inconnu {p}")
        for code, clauses in c.frameworks.items():
            if code not in frameworks:
                errors.append(f"{c.id} : référentiel inconnu {code}")
                continue
            for cl in clauses:
                if cl not in frameworks[code].clauses:
                    warnings.append(f"{c.id} : clause {code} {cl} absente du référentiel")
    for r in rules:
        for cid in r.conditions.all_of + r.conditions.any_of:
            if cid not in controls:
                errors.append(f"règle {r.code} : contrôle inconnu {cid}")
    for prof in profiles.values():
        for cid in prof.weights:
            if cid not in controls:
                errors.append(f"profil {prof.code} : contrôle inconnu {cid}")
    if errors:
        raise LibraryError("bibliothèque invalide :\n  - " + "\n  - ".join(errors))
    return Library(controls=controls, frameworks=frameworks, profiles=profiles, rules=rules, warnings=warnings)


def validate_control_yaml(text: str) -> Control:
    """Valide une fiche isolée (route /controls/validate)."""
    load_plugins()
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise LibraryError("le document YAML doit être un objet")
    return Control.model_validate(data)


TARGET_TYPES_ALL = TARGET_TYPES

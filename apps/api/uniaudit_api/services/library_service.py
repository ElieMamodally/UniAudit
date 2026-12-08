"""Bibliothèque de contrôles : chargement, synchronisation versionnée en base et
configuration effective par couches (plateforme → profil → organisation)."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

from sqlalchemy import select
from sqlalchemy.orm import Session
from uniaudit_engine.library import Control, Library, load_library
from uniaudit_engine.result import sha256_hex
from uniaudit_engine.scoring import DEFAULT_CRITICAL_CAP, DEFAULT_THRESHOLDS

from ..config import get_settings
from ..models import ControlDefinition, Organization, OrgControlOverride


@lru_cache
def get_library() -> Library:
    return load_library(get_settings().library_path)


def reload_library() -> Library:
    get_library.cache_clear()
    return get_library()


def sync_definitions(db: Session) -> int:
    """Enregistre chaque nouvelle version de fiche (contexte plateforme requis)."""
    lib = get_library()
    added = 0
    for c in lib.controls.values():
        definition = c.model_dump(mode="json")
        digest = sha256_hex(definition)
        existing = db.scalar(select(ControlDefinition).where(ControlDefinition.code == c.id,
                                                             ControlDefinition.version == c.version))
        if existing is None:
            for old in db.scalars(select(ControlDefinition).where(ControlDefinition.code == c.id)):
                old.is_current = False
            db.add(ControlDefinition(code=c.id, version=c.version, title=c.title, target=c.target,
                                     access_level=c.access_level, severity=c.severity, weight=c.weight, mvp=c.mvp,
                                     definition=definition, definition_sha256=digest, is_current=True))
            added += 1
        elif existing.definition_sha256 != digest:
            raise ValueError(f"{c.id} v{c.version} modifié sans changement de version : incrémenter `version`")
    return added


@dataclass
class EffectiveControl:
    control: Control
    enabled: bool
    weight: int
    justification: str | None
    overridden: bool


def thresholds_for(org: Organization) -> tuple[dict[str, float], float]:
    lib = get_library()
    profile = lib.profiles.get(org.profile_code)
    t = dict(DEFAULT_THRESHOLDS)
    cap = DEFAULT_CRITICAL_CAP
    if profile:
        t.update(profile.thresholds)
        cap = profile.critical_cap
    if org.thresholds:
        t.update({k: float(v) for k, v in org.thresholds.items() if k in ("green", "orange")})
    return t, cap


def effective_controls(db: Session, org: Organization) -> list[EffectiveControl]:
    lib = get_library()
    overrides = {o.control_code: o for o in db.scalars(
        select(OrgControlOverride).where(OrgControlOverride.organization_id == org.id))}
    out = []
    for c in sorted(lib.profile_controls(org.profile_code), key=lambda c: c.id):
        o = overrides.get(c.id)
        out.append(EffectiveControl(
            control=c,
            enabled=o.enabled if o else True,
            weight=(o.weight if o and o.weight else lib.weight(c.id, org.profile_code)),
            justification=o.justification if o else None,
            overridden=o is not None,
        ))
    return out

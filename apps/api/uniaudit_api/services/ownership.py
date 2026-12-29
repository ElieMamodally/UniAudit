"""Validation de propriété (CDC F-04) : DNS TXT ou fichier HTTP, jeton haché à durée limitée.

Aucun audit n'est possible tant que la propriété n'est pas validée, et la validation
expire ou tombe si l'adresse de l'actif change (revalidation obligatoire).
"""
from __future__ import annotations

from datetime import timedelta
from urllib.parse import urlparse

import dns.resolver
import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session
from uniaudit_connectors.guarded import guarded_client
from uniaudit_engine.network_guard import BlockedTarget

from ..config import get_settings
from ..deps import now
from ..models import Asset, OwnershipValidation
from ..security import constant_eq, new_token, token_hash

DNS_PREFIX = "uniaudit-verification="
WELL_KNOWN = "/.well-known/uniaudit-verification.txt"


class OwnershipError(ValueError):
    pass


def asset_domain(asset: Asset) -> str:
    addr = asset.address if "://" in asset.address else "//" + asset.address
    host = urlparse(addr).hostname
    if not host:
        raise OwnershipError("adresse de l'actif invalide")
    return host.lower()


def initiate(db: Session, asset: Asset, method: str, user_id) -> tuple[OwnershipValidation, dict[str, str]]:
    if method not in ("dns_txt", "http_file"):
        raise OwnershipError("méthode inconnue (dns_txt ou http_file)")
    token = new_token(24)
    domain = asset_domain(asset)
    v = OwnershipValidation(organization_id=asset.organization_id, asset_id=asset.id, method=method, domain=domain,
                            token_hash=token_hash(token), token_hint=token[:6], created_by=user_id,
                            token_expires_at=now() + timedelta(hours=get_settings().ownership_token_hours))
    db.add(v)
    if method == "dns_txt":
        instructions = {"type": "TXT", "name": domain, "value": f"{DNS_PREFIX}{token}"}
    else:
        instructions = {"url": f"https://{domain}{WELL_KNOWN}", "content": token,
                        "alternative": f"http://{domain}{WELL_KNOWN}"}
    return v, instructions


def _dns_values(domain: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=5)
    except Exception as exc:  # noqa: BLE001
        raise OwnershipError(f"enregistrement TXT introuvable ({exc.__class__.__name__})") from exc
    return ["".join(p.decode() for p in r.strings) for r in answers]


def _http_content(domain: str) -> list[str]:
    allowed = get_settings().lab_allowed_cidrs
    found = []
    for scheme in ("https", "http"):
        try:
            with guarded_client(allowed, timeout=8) as client:
                r = client.get(f"{scheme}://{domain}{WELL_KNOWN}")
            if r.status_code == 200:
                found.append(r.text.strip()[:200])
        except BlockedTarget as exc:
            raise OwnershipError(str(exc)) from exc
        except httpx.HTTPError:
            continue
    if not found:
        raise OwnershipError(f"fichier {WELL_KNOWN} introuvable")
    return found


def verify(db: Session, v: OwnershipValidation, token_candidates: list[str] | None = None, user_id=None) -> bool:
    """Vérifie côté serveur. `token_candidates` sert aux tests (injection des valeurs lues)."""
    if v.validated_at is not None:
        return True
    if v.token_expires_at <= now():
        v.last_error = "jeton expiré : relancer la procédure"
        return False
    try:
        if token_candidates is None:
            raw = _dns_values(v.domain) if v.method == "dns_txt" else _http_content(v.domain)
        else:
            raw = token_candidates
    except OwnershipError as exc:
        v.last_error = str(exc)
        return False
    tokens = [x[len(DNS_PREFIX):] if x.startswith(DNS_PREFIX) else x for x in raw]
    if not any(constant_eq(token_hash(t.strip()), v.token_hash) for t in tokens):
        v.last_error = "jeton absent ou incorrect"
        return False
    asset = db.get(Asset, v.asset_id)
    if asset is None or asset_domain(asset) != v.domain:
        v.last_error = "l'adresse de l'actif a changé depuis le lancement de la validation"
        return False
    v.validated_at = now()
    v.validated_by = user_id
    v.valid_until = now() + timedelta(days=get_settings().ownership_validity_days)
    v.last_error = None
    asset.ownership_status = "validated"
    asset.ownership_expires_at = v.valid_until
    asset.ownership_domain = v.domain
    return True


def is_authorized(asset: Asset) -> tuple[bool, str]:
    """Contrôle effectué par l'API ET par le worker juste avant l'exécution."""
    if asset.archived_at is not None:
        return False, "actif archivé"
    if asset.ownership_status != "validated":
        return False, "propriété non validée"
    if asset.ownership_expires_at is None or asset.ownership_expires_at <= now():
        return False, "validation de propriété expirée"
    if asset.ownership_domain != asset_domain(asset):
        return False, "adresse modifiée depuis la validation : revalidation requise"
    return True, "ok"


def invalidate_on_address_change(db: Session, asset: Asset) -> None:
    asset.ownership_status = "pending"
    asset.ownership_expires_at = None
    asset.ssh_host_fingerprint = None


def latest(db: Session, asset: Asset) -> OwnershipValidation | None:
    return db.scalar(select(OwnershipValidation).where(OwnershipValidation.asset_id == asset.id)
                     .order_by(OwnershipValidation.created_at.desc()).limit(1))

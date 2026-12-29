"""Dépendances FastAPI : session, CSRF, organisation active, permissions, journal."""
from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from . import rbac
from .config import get_settings
from .db import new_session, set_context
from .models import AuditLog, Membership, Organization, User, UserSession
from .security import constant_eq, pseudonymize_ip, redact, token_hash

SESSION_COOKIE = "ua_session"
CSRF_COOKIE = "ua_csrf"
CSRF_HEADER = "X-CSRF-Token"
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


def now() -> datetime:
    return datetime.now(UTC)


def client_ip(request: Request) -> str | None:
    """Adresse du client. Derrière un proxy, seul l'en-tête que celui-ci réécrit toujours est fiable
    (UNIAUDIT_CLIENT_IP_HEADER) ; X-Forwarded-For peut être préfixé par le client."""
    header = get_settings().client_ip_header
    if header and (value := request.headers.get(header, "").strip()):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    return request.client.host if request.client else None


def get_db() -> Iterator[Session]:
    db = new_session()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def problem(code: int, message: str, error: str | None = None) -> HTTPException:
    return HTTPException(status_code=code, detail={"error": error or str(code), "message": message})


@dataclass
class Auth:
    user: User
    session: UserSession
    db: Session


def _load_session(request: Request, db: Session, require_mfa: bool) -> Auth:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise problem(401, "authentification requise", "unauthenticated")
    s = db.scalar(select(UserSession).where(UserSession.token_hash == token_hash(token)))
    if s is None or s.revoked_at is not None or s.expires_at <= now():
        raise problem(401, "session expirée ou révoquée", "unauthenticated")
    user = db.get(User, s.user_id)
    if user is None or not user.is_active:
        raise problem(401, "compte désactivé", "unauthenticated")
    if require_mfa and not s.mfa_ok:
        raise problem(403, "configuration de la double authentification requise", "mfa_setup_required")
    if request.method in UNSAFE:
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent or not constant_eq(sent, s.csrf_token) or not constant_eq(request.cookies.get(CSRF_COOKIE, ""), s.csrf_token):
            raise problem(403, "jeton CSRF invalide", "csrf")
    db.info["user_id"] = user.id
    return Auth(user, s, db)


def authenticated(request: Request, db: Session = Depends(get_db)) -> Auth:
    return _load_session(request, db, require_mfa=True)


def authenticated_partial(request: Request, db: Session = Depends(get_db)) -> Auth:
    """Session ouverte mais MFA éventuellement non encore configurée (routes MFA uniquement)."""
    return _load_session(request, db, require_mfa=False)


@dataclass
class Ctx:
    user: User
    role: str
    org_id: uuid.UUID
    db: Session
    request: Request

    @property
    def org(self) -> Organization:
        o = self.db.get(Organization, self.org_id)
        if o is None:  # garanti par require() ; garde pour le typage
            raise problem(404, "organisation introuvable", "not_found")
        return o

    def can(self, permission: str) -> bool:
        return rbac.allowed(self.role, permission)

    def log(self, action: str, object_type: str | None = None, object_id: Any = None,
            detail: dict | None = None) -> None:
        journal(self.db, self.org_id, self.user.id, action, object_type, object_id, detail, self.request)


def journal(db: Session, org_id, user_id, action: str, object_type: str | None = None, object_id: Any = None,
            detail: dict | None = None, request: Request | None = None) -> None:
    # INSERT sans RETURNING : la politique RLS de lecture du journal ne doit pas bloquer l'écriture
    db.execute(insert(AuditLog).values(
        organization_id=org_id, user_id=user_id, action=action, object_type=object_type,
        object_id=str(object_id) if object_id is not None else None, detail=redact(detail or {}),
        ip_pseudo=pseudonymize_ip(client_ip(request)) if request else None))


def active_membership(db: Session, user_id: uuid.UUID, org_id: uuid.UUID) -> Membership | None:
    m = db.scalar(select(Membership).where(Membership.user_id == user_id, Membership.organization_id == org_id))
    if m is None or m.revoked_at is not None or (m.expires_at is not None and m.expires_at <= now()):
        return None
    return m


def _require_enrolled_mfa(auth: Auth) -> None:
    """Un membre promu en cours de session ne doit pas exercer un rôle privilégié sans MFA."""
    if not auth.user.mfa_enabled:
        raise problem(403, "configuration de la double authentification requise", "mfa_setup_required")


def require(permission: str):
    """Vérifie l'organisation active (en-tête X-Organization-Id), l'adhésion et la permission,
    puis place la session base de données dans le contexte RLS de cette organisation."""

    def dep(request: Request, auth: Auth = Depends(authenticated),
            x_organization_id: str | None = Header(default=None)) -> Ctx:
        if not x_organization_id:
            raise problem(400, "en-tête X-Organization-Id requis", "organization_required")
        try:
            org_id = uuid.UUID(x_organization_id)
        except ValueError as exc:
            raise problem(400, "identifiant d'organisation invalide") from exc
        set_context(auth.db, org_id=None, user_id=auth.user.id, platform=False)
        m = active_membership(auth.db, auth.user.id, org_id)
        if m is None:
            # Même réponse que pour une organisation inexistante : pas d'énumération
            raise problem(404, "organisation introuvable", "not_found")
        set_context(auth.db, org_id=org_id, user_id=auth.user.id, platform=False)
        org = auth.db.get(Organization, org_id)
        if org is None or org.status != "active":
            raise problem(403, "organisation suspendue", "suspended")
        if not rbac.allowed(m.role, permission):
            raise problem(403, "action non autorisée pour votre rôle", "forbidden")
        if m.role in rbac.PRIVILEGED_ROLES:
            _require_enrolled_mfa(auth)
        return Ctx(auth.user, m.role, org_id, auth.db, request)

    return dep


def require_platform_admin(request: Request, auth: Auth = Depends(authenticated)) -> Auth:
    if not auth.user.is_platform_admin:
        raise problem(403, "réservé à l'administrateur plateforme", "forbidden")
    _require_enrolled_mfa(auth)
    set_context(auth.db, org_id=None, user_id=auth.user.id, platform=True)
    return auth


def get_or_404(db: Session, model, obj_id, org_id: uuid.UUID):
    """Lecture d'un objet de l'organisation active ; filtre applicatif en plus de RLS."""
    try:
        obj_id = uuid.UUID(str(obj_id))
    except ValueError as exc:
        raise problem(404, "introuvable", "not_found") from exc
    obj = db.get(model, obj_id)
    if obj is None or getattr(obj, "organization_id", org_id) != org_id:
        raise problem(404, "introuvable", "not_found")
    return obj


def paginate(page: int = 1, size: int = 50) -> tuple[int, int]:
    page = max(page, 1)
    size = min(max(size, 1), 200)
    return (page - 1) * size, size


ensure_status = status

"""/auth : connexion, MFA TOTP, réinitialisation, invitations, sessions (CDC F-01)."""
from __future__ import annotations

import time
from collections import defaultdict, deque
from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import set_context
from ..deps import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    Auth,
    authenticated,
    authenticated_partial,
    client_ip,
    get_db,
    journal,
    now,
    problem,
)
from ..models import Membership, OneTimeToken, Organization, User, UserSession
from ..rbac import PRIVILEGED_ROLES, ROLE_LABELS_FR
from ..security import (
    DUMMY_HASH,
    WeakPassword,
    check_password_policy,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    new_token,
    new_totp_secret,
    pseudonymize_ip,
    token_hash,
    totp_uri,
    verify_password,
    verify_totp,
)
from ..services.notifications import send_email

router = APIRouter(prefix="/auth", tags=["auth"])

# Limitation par IP (en plus du verrouillage par compte) : 20 tentatives / 5 min
_ip_attempts: dict[str, deque] = defaultdict(deque)


def _ip_limited(ip: str | None, record: bool = True) -> bool:
    """Vrai si l'IP a dépassé 20 événements en 5 minutes ; `record` ajoute l'événement courant."""
    if not ip:
        return False
    t = time.monotonic()
    if len(_ip_attempts) > 5000:  # borne mémoire : on oublie les adresses inactives
        for k in [k for k, v in list(_ip_attempts.items()) if not v or t - v[-1] > 300]:
            _ip_attempts.pop(k, None)
    q = _ip_attempts[ip]
    while q and t - q[0] > 300:
        q.popleft()
    if record:
        q.append(t)
    return len(q) > 20


def _ip_failure(ip: str | None) -> None:
    if ip:
        _ip_attempts[ip].append(time.monotonic())


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=256)
    otp: str | None = Field(default=None, max_length=10)


def _account_failure(user: User) -> None:
    """Échec de mot de passe OU de code TOTP : même compteur, même verrouillage."""
    s = get_settings()
    user.failed_logins += 1
    if user.failed_logins >= s.login_max_failures:
        user.locked_until = now() + timedelta(minutes=s.login_lock_minutes)
        user.failed_logins = 0


def requires_mfa(db: Session, user: User) -> bool:
    if user.is_platform_admin:
        return True
    set_context(db, user_id=user.id)
    roles = set(db.scalars(select(Membership.role).where(Membership.user_id == user.id,
                                                         Membership.revoked_at.is_(None))))
    return bool(roles & PRIVILEGED_ROLES)


def _open_session(db: Session, response: Response, user: User, request: Request, mfa_ok: bool) -> UserSession:
    s = get_settings()
    token, csrf = new_token(), new_token(24)
    sess = UserSession(user_id=user.id, token_hash=token_hash(token), csrf_token=csrf, mfa_ok=mfa_ok,
                       ip_pseudo=pseudonymize_ip(client_ip(request)),
                       expires_at=now() + timedelta(hours=s.session_hours))
    db.add(sess)
    max_age = s.session_hours * 3600
    response.set_cookie(SESSION_COOKIE, token, httponly=True, secure=s.cookie_secure, samesite="strict",
                        max_age=max_age, path="/")
    # Lu par le front et renvoyé en en-tête (double soumission liée à la session)
    response.set_cookie(CSRF_COOKIE, csrf, httponly=False, secure=s.cookie_secure, samesite="strict",
                        max_age=max_age, path="/")
    return sess


def me_payload(db: Session, user: User, sess: UserSession) -> dict:
    set_context(db, user_id=user.id)
    rows = db.execute(select(Membership, Organization).join(Organization, Organization.id == Membership.organization_id)
                      .where(Membership.user_id == user.id, Membership.revoked_at.is_(None))).all()
    orgs = [{"id": str(o.id), "name": o.name, "profile": o.profile_code, "role": m.role,
             "role_label": ROLE_LABELS_FR[m.role], "status": o.status,
             "expires_at": m.expires_at.isoformat() if m.expires_at else None}
            for m, o in rows if (m.expires_at is None or m.expires_at > now())]
    required = requires_mfa(db, user)
    return {"id": str(user.id), "email": user.email, "full_name": user.full_name, "mfa_enabled": user.mfa_enabled,
            "mfa_required": required, "mfa_ok": sess.mfa_ok and (user.mfa_enabled or not required),
            "is_platform_admin": user.is_platform_admin, "organizations": orgs, "csrf_token": sess.csrf_token}


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if _ip_limited(ip, record=False):  # seuls les échecs sont comptés
        raise problem(429, "trop de tentatives, réessayez plus tard", "rate_limited")
    user = db.scalar(select(User).where(func.lower(User.email) == body.email.lower()))
    generic = problem(401, "identifiant, mot de passe ou code incorrect", "invalid_credentials")
    if user is None:
        verify_password(DUMMY_HASH, body.password)  # temps de réponse homogène (anti-énumération)
        journal(db, None, None, "auth.login_failed", "user", None, {"reason": "unknown"}, request)
        db.commit()
        _ip_failure(ip)
        raise generic
    if user.locked_until and user.locked_until > now():
        journal(db, None, user.id, "auth.login_locked", "user", user.id, None, request)
        db.commit()
        raise problem(429, "compte temporairement verrouillé après plusieurs échecs", "locked")
    if not user.is_active or not verify_password(user.password_hash, body.password):
        _account_failure(user)
        journal(db, None, user.id, "auth.login_failed", "user", user.id, {"reason": "password"}, request)
        db.commit()
        _ip_failure(ip)
        raise generic
    mfa_ok = True
    if user.mfa_enabled:
        if not body.otp:
            raise problem(401, "code de double authentification requis", "mfa_required")
        step = verify_totp(decrypt_secret(user.mfa_secret_enc or ""), body.otp, user.mfa_last_step)
        if step is None:
            _account_failure(user)
            journal(db, None, user.id, "auth.login_failed", "user", user.id, {"reason": "otp"}, request)
            db.commit()
            _ip_failure(ip)
            raise generic
        user.mfa_last_step = step
    elif requires_mfa(db, user):
        mfa_ok = False  # session limitée à la configuration de la MFA
    user.failed_logins, user.locked_until, user.last_login_at = 0, None, now()
    sess = _open_session(db, response, user, request, mfa_ok)
    journal(db, None, user.id, "auth.login", "user", user.id, {"mfa": user.mfa_enabled}, request)
    db.flush()
    return me_payload(db, user, sess)


@router.post("/logout")
def logout(response: Response, auth: Auth = Depends(authenticated_partial)):
    auth.session.revoked_at = now()
    journal(auth.db, None, auth.user.id, "auth.logout", "user", auth.user.id)
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(auth: Auth = Depends(authenticated_partial)):
    return me_payload(auth.db, auth.user, auth.session)


@router.post("/mfa/setup")
def mfa_setup(auth: Auth = Depends(authenticated_partial)):
    if auth.user.mfa_enabled:
        raise problem(409, "double authentification déjà active")
    secret = new_totp_secret()
    auth.user.mfa_secret_enc = encrypt_secret(secret)
    return {"secret": secret, "otpauth_uri": totp_uri(secret, auth.user.email)}


class CodeIn(BaseModel):
    code: str = Field(max_length=10)


@router.post("/mfa/verify")
def mfa_verify(body: CodeIn, request: Request, auth: Auth = Depends(authenticated_partial)):
    if _ip_limited(client_ip(request)):
        raise problem(429, "trop de tentatives, réessayez plus tard", "rate_limited")
    if auth.user.mfa_enabled:
        raise problem(409, "double authentification déjà active")
    step = verify_totp(decrypt_secret(auth.user.mfa_secret_enc), body.code) if auth.user.mfa_secret_enc else None
    if step is None:
        _ip_failure(client_ip(request))
        raise problem(400, "code invalide", "invalid_code")
    auth.user.mfa_enabled, auth.user.mfa_last_step = True, step
    auth.session.mfa_ok = True
    journal(auth.db, None, auth.user.id, "auth.mfa_enabled", "user", auth.user.id, None, request)
    return me_payload(auth.db, auth.user, auth.session)


class ResetRequestIn(BaseModel):
    email: EmailStr


@router.post("/password-reset/request", status_code=202)
def reset_request(body: ResetRequestIn, request: Request, tasks: BackgroundTasks, db: Session = Depends(get_db)):
    if _ip_limited(client_ip(request)):
        raise problem(429, "trop de demandes", "rate_limited")
    user = db.scalar(select(User).where(func.lower(User.email) == body.email.lower(), User.is_active))
    if user:
        token = new_token()
        db.add(OneTimeToken(purpose="password_reset", token_hash=token_hash(token), user_id=user.id,
                            expires_at=now() + timedelta(minutes=30)))
        # Après la réponse : ni le délai ni un échec SMTP ne doivent révéler l'existence du compte
        tasks.add_task(send_email, [user.email], "[UniAudit] Réinitialisation du mot de passe",
                   f"Lien valable 30 minutes, utilisable une seule fois :\n"
                   f"{get_settings().public_url}/reinitialisation#token={token}\n"
                   "Si vous n'êtes pas à l'origine de cette demande, ignorez ce message.")
        journal(db, None, user.id, "auth.password_reset_requested", "user", user.id, None, request)
    return {"message": "si le compte existe, un lien a été envoyé"}  # réponse identique dans tous les cas


class ResetConfirmIn(BaseModel):
    token: str = Field(max_length=200)
    new_password: str = Field(max_length=256)


def _consume_token(db: Session, token: str, purpose: str) -> OneTimeToken:
    t = db.scalar(select(OneTimeToken).where(OneTimeToken.token_hash == token_hash(token),
                                             OneTimeToken.purpose == purpose).with_for_update())
    if t is None or t.used_at is not None or t.expires_at <= now():
        raise problem(400, "lien invalide, expiré ou déjà utilisé", "invalid_token")
    t.used_at = now()
    return t


@router.post("/password-reset/confirm")
def reset_confirm(body: ResetConfirmIn, request: Request, db: Session = Depends(get_db)):
    t = _consume_token(db, body.token, "password_reset")
    user = db.get(User, t.user_id)
    if user is None or not user.is_active:
        raise problem(400, "lien invalide, expiré ou déjà utilisé", "invalid_token")
    try:
        check_password_policy(body.new_password, user.email)
    except WeakPassword as exc:
        raise problem(400, str(exc), "weak_password") from exc
    user.password_hash = hash_password(body.new_password)
    user.failed_logins, user.locked_until = 0, None
    db.execute(update(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
               .values(revoked_at=now()))
    journal(db, None, user.id, "auth.password_reset", "user", user.id, None, request)
    return {"ok": True}


class AcceptIn(BaseModel):
    token: str = Field(max_length=200)
    full_name: str = Field(default="", max_length=200)
    password: str | None = Field(default=None, max_length=256)


@router.post("/invitations/accept")
def accept_invitation(body: AcceptIn, request: Request, db: Session = Depends(get_db)):
    t = _consume_token(db, body.token, "invitation")
    user = db.scalar(select(User).where(func.lower(User.email) == (t.email or "").lower()))
    if user is None:
        if not body.password:
            raise problem(400, "mot de passe requis pour créer le compte", "password_required")
        try:
            check_password_policy(body.password, t.email)
        except WeakPassword as exc:
            raise problem(400, str(exc), "weak_password") from exc
        user = User(email=t.email, full_name=body.full_name, password_hash=hash_password(body.password))
        db.add(user)
        db.flush()
    set_context(db, org_id=t.organization_id, user_id=user.id)
    if db.scalar(select(Membership).where(Membership.user_id == user.id,
                                          Membership.organization_id == t.organization_id)) is None:
        db.add(Membership(user_id=user.id, organization_id=t.organization_id, role=t.role,
                          expires_at=t.membership_expires_at))
    journal(db, t.organization_id, user.id, "member.joined", "user", user.id, {"role": t.role}, request)
    return {"ok": True, "email": user.email}


class PasswordChangeIn(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


@router.post("/password/change")
def change_password(body: PasswordChangeIn, request: Request, auth: Auth = Depends(authenticated)):
    ip = client_ip(request)
    if _ip_limited(ip, record=False):
        raise problem(429, "trop de tentatives, réessayez plus tard", "rate_limited")
    if not verify_password(auth.user.password_hash, body.current_password):
        _ip_failure(ip)
        raise problem(400, "mot de passe actuel incorrect")
    try:
        check_password_policy(body.new_password, auth.user.email)
    except WeakPassword as exc:
        raise problem(400, str(exc), "weak_password") from exc
    auth.user.password_hash = hash_password(body.new_password)
    auth.db.execute(update(UserSession).where(UserSession.user_id == auth.user.id, UserSession.id != auth.session.id,
                                              UserSession.revoked_at.is_(None)).values(revoked_at=now()))
    journal(auth.db, None, auth.user.id, "auth.password_changed", "user", auth.user.id, None, request)
    return {"ok": True}


@router.post("/sessions/revoke-others")
def revoke_others(auth: Auth = Depends(authenticated)):
    res = auth.db.execute(update(UserSession).where(UserSession.user_id == auth.user.id,
                                                  UserSession.id != auth.session.id,
                                                  UserSession.revoked_at.is_(None)).values(revoked_at=now()))
    return {"revoked": getattr(res, "rowcount", 0)}

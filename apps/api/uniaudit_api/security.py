"""Primitives de sécurité : Argon2id, jetons, TOTP, chiffrement des secrets, pseudonymisation."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from typing import Any

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet, InvalidToken

from .config import get_settings

_ph = PasswordHasher()  # Argon2id, paramètres par défaut (RFC 9106, profil bas mémoire)
# Chaque calcul réserve 64 Mio : sans borne, des connexions simultanées épuiseraient la mémoire
_ph_slots = threading.BoundedSemaphore(2)

COMMON_PASSWORDS = {
    "password", "motdepasse", "azerty", "azertyuiop", "qwerty", "123456789012", "000000000000",
    "password1234", "motdepasse123", "administrator", "bienvenue123", "soleil123456", "changeme1234",
    "uniaudit1234", "welcome12345", "iloveyou1234", "passw0rd1234",
}


class WeakPassword(ValueError):
    pass


def check_password_policy(password: str, email: str | None = None) -> None:
    if len(password) < 12:
        raise WeakPassword("le mot de passe doit contenir au moins 12 caractères")
    if len(password) > 256:
        raise WeakPassword("mot de passe trop long")
    low = password.lower()
    if low in COMMON_PASSWORDS or len(set(low)) < 5:
        raise WeakPassword("mot de passe trop courant ou trop répétitif")
    local = (email or "").split("@")[0].lower()
    if len(local) >= 4 and local in low:  # un identifiant très court figurerait dans presque tout mot de passe
        raise WeakPassword("le mot de passe ne doit pas contenir l'identifiant")


def hash_password(password: str) -> str:
    with _ph_slots:
        return _ph.hash(password)


def verify_password(hashed: str, password: str) -> bool:
    try:
        with _ph_slots:
            return _ph.verify(hashed, password)
    except (VerificationError, InvalidHashError):
        return False


DUMMY_HASH = _ph.hash("uniaudit-dummy-password-for-timing")


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def token_hash(token: str) -> str:
    """Empreinte HMAC d'un jeton (sessions, liens, validation de propriété)."""
    key = get_settings().session_secret.encode()
    return hmac.new(key, token.encode(), hashlib.sha256).hexdigest()


def constant_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


# --- TOTP -------------------------------------------------------------------
def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="UniAudit")


def verify_totp(secret: str, code: str, last_step: int | None = None) -> int | None:
    """Renvoie le pas de temps du code accepté, ou None. Un pas déjà utilisé est refusé (RFC 6238 §5.2)."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isascii() and code.isdigit()):
        return None
    totp = pyotp.TOTP(secret)
    current = int(time.time()) // totp.interval
    for step in (current - 1, current, current + 1):
        if constant_eq(totp.generate_otp(step), code) and (last_step is None or step > last_step):
            return step
    return None


# --- Chiffrement des secrets (clé hors base) ---------------------------------
def fernet_key(raw: str) -> str:
    """Accepte aussi une clé de 32 octets en base64 standard (valeur générée par Render)."""
    return raw.strip().replace("+", "-").replace("/", "_")


def _fernet() -> Fernet:
    key = get_settings().secrets_key
    if not key:
        if get_settings().is_prod:
            raise RuntimeError("UNIAUDIT_SECRETS_KEY manquante")
        # Développement : clé dérivée, jamais utilisée en production (voir config.get_settings)
        key = base64.urlsafe_b64encode(hashlib.sha256(b"uniaudit-dev-secrets").digest()).decode()
    return Fernet(fernet_key(key).encode())


def encrypt_secret(data: dict[str, Any] | str) -> str:
    raw = data if isinstance(data, str) else json.dumps(data)
    return _fernet().encrypt(raw.encode()).decode()


def decrypt_secret(blob: str) -> Any:
    try:
        raw = _fernet().decrypt(blob.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("secret indéchiffrable (clé de chiffrement modifiée ?)") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def pseudonymize_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    salt = get_settings().ip_pseudonymization_salt.encode()
    return "ip-" + hmac.new(salt, ip.encode(), hashlib.sha256).hexdigest()[:16]


SECRET_KEYS = {"password", "private_key", "passphrase", "secret", "token", "api_key"}


def redact(data: Any) -> Any:
    """Masque les secrets avant journalisation, notification ou export."""
    if isinstance(data, dict):
        return {k: ("***" if k.lower() in SECRET_KEYS else redact(v)) for k, v in data.items()}
    if isinstance(data, list):
        return [redact(x) for x in data]
    return data

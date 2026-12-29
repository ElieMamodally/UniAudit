"""Paramètres de la plateforme (couche « Plateforme » de la configuration par couches)."""
from __future__ import annotations

import base64
import os
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]


def _normalize_db_url(url: str) -> str:
    """Compatibilité hébergeurs (Render fournit postgres:// ou postgresql://)."""
    url = (url or "").strip()
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url[len("postgres://") :]
    elif url.startswith("postgresql://") and "+" not in url.split("://", 1)[0]:
        url = "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def _derive_app_db_url(admin_url: str, app_password: str, app_user: str = "uniaudit_app") -> str:
    """Construit l'URL du rôle applicatif (sans BYPASSRLS) à partir de l'URL admin."""
    if not admin_url:
        return admin_url
    parts = urlsplit(admin_url)
    if not parts.hostname:
        return admin_url
    userinfo = quote(app_user, safe="")
    if app_password:
        userinfo += ":" + quote(app_password, safe="")
    host = parts.hostname
    netloc = f"{userinfo}@{host}"
    if parts.port:
        netloc += f":{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="UNIAUDIT_", env_file=".env", extra="ignore")

    env: str = "dev"  # dev | test | prod
    # Rôle applicatif sans BYPASSRLS ni droit de suppression sur preuves/journal
    database_url: str = "postgresql+psycopg://uniaudit_app:uniaudit_app@localhost:55432/uniaudit"
    # Rôle propriétaire : migrations et purge uniquement
    database_admin_url: str = "postgresql+psycopg://postgres:postgres@localhost:55432/uniaudit"
    app_db_password: str = "uniaudit_app"
    app_db_user: str = "uniaudit_app"
    # Repli hébergeur managé (Render) : si CREATE ROLE est refusé, le rôle unique
    # non-superuser du Blueprint reste utilisé avec RLS FORCE sur toutes les tables.
    allow_single_role: bool = False
    redis_url: str = "redis://localhost:56379/0"
    celery_eager: bool = False
    # Hébergement à un seul service : audits et planifications exécutés dans l'API, sans Celery ni Redis
    inline_worker: bool = False
    web_dir: Path | None = None  # interface compilée servie par l'API (None : servie par nginx)
    reports_in_db: bool = False  # PDF en base quand le disque de l'hébergeur est éphémère
    # En-tête d'adresse client réécrit par le proxy de confiance (Render/Cloudflare : CF-Connecting-IP)
    client_ip_header: str = ""
    # Premier administrateur plateforme, créé seulement s'il n'en existe aucun
    bootstrap_admin_email: str = ""
    bootstrap_admin_password: str = ""

    # Secrets : jamais dans Git (voir .env.example)
    session_secret: str = Field(default="dev-only-change-me-0123456789abcdef", min_length=32)
    secrets_key: str = ""  # clé Fernet des secrets cibles, hors base
    ip_pseudonymization_salt: str = "dev-salt"

    library_path: Path = REPO_ROOT / "library"
    storage_dir: Path = REPO_ROOT / "storage"
    # Origines front autorisées (CORS), séparées par des virgules.
    frontend_origin: str = "http://localhost:5173"
    public_url: str = "http://localhost:5173"

    cookie_secure: bool = False  # True derrière HTTPS (prod)
    session_hours: int = 8
    login_max_failures: int = 5
    login_lock_minutes: int = 15

    # Laboratoire uniquement : réseaux privés autorisés (vide en production)
    lab_allowed_cidrs: list[str] = Field(default_factory=list)
    # Validation de propriété : en laboratoire, autoriser les cibles en IP privée
    ownership_token_hours: int = 72
    ownership_validity_days: int = 365

    request_delay_s: float = 0.2
    max_login_attempts: int = 8

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "uniaudit@localhost"
    smtp_starttls: bool = True

    @field_validator("database_url", "database_admin_url", mode="before")
    @classmethod
    def _db_urls(cls, v: str) -> str:
        return _normalize_db_url(str(v))

    @field_validator("frontend_origin", "public_url", mode="before")
    @classmethod
    def _strip_urls(cls, v: str) -> str:
        return str(v).strip().rstrip("/")

    @property
    def frontend_origins(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.frontend_origin.split(",") if o.strip()]

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    external = os.environ.get("RENDER_EXTERNAL_URL", "").rstrip("/")
    if external:  # URL attribuée par Render, sauf valeur explicite (domaine personnalisé)
        s = s.model_copy(update={k: external for k in ("public_url", "frontend_origin")
                                 if k not in s.model_fields_set or not getattr(s, k)})
    # Déploiement managé avec deux rôles : si l'URL applicative n'est pas fournie explicitement,
    # on la dérive de l'URL admin avec le rôle applicatif non-privilégié.
    # En mode « rôle unique » (UNIAUDIT_ALLOW_SINGLE_ROLE), aucun rôle n'est dérivé :
    # on garde le rôle non-superuser de l'hébergeur avec RLS FORCE actif.
    if (s.is_prod and not s.allow_single_role and s.database_url == s.database_admin_url
            and s.app_db_password not in ("", "uniaudit_app")):
        derived = _derive_app_db_url(s.database_admin_url, s.app_db_password, s.app_db_user)
        if derived != s.database_url:
            s = s.model_copy(update={"database_url": derived})
    if s.is_prod and (
        s.session_secret.startswith("dev-")
        or len(s.session_secret) < 32
        or not s.secrets_key
        or not s.cookie_secure
        or s.ip_pseudonymization_salt in ("", "dev-salt")
    ):
        raise RuntimeError("configuration de production incomplète : secrets et cookie_secure obligatoires")
    if s.is_prod:
        try:
            key_ok = len(base64.urlsafe_b64decode(s.secrets_key.strip().replace("+", "-").replace("/", "_"))) == 32
        except ValueError:
            key_ok = False
        if not key_ok:
            raise RuntimeError("UNIAUDIT_SECRETS_KEY invalide : 32 octets en base64 attendus")
    if s.is_prod and s.database_url == s.database_admin_url and not s.allow_single_role:
        raise RuntimeError(
            "configuration de production incomplète : UNIAUDIT_DATABASE_URL doit utiliser le rôle applicatif "
            "(distinct de UNIAUDIT_DATABASE_ADMIN_URL) pour appliquer l'isolation RLS"
        )
    return s

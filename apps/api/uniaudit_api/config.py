"""Paramètres de la plateforme (couche « Plateforme » de la configuration par couches)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="UNIAUDIT_", env_file=".env", extra="ignore")

    env: str = "dev"  # dev | test | prod
    # Rôle applicatif sans BYPASSRLS ni droit de suppression sur preuves/journal
    database_url: str = "postgresql+psycopg://uniaudit_app:uniaudit_app@localhost:55432/uniaudit"
    # Rôle propriétaire : migrations et purge uniquement
    database_admin_url: str = "postgresql+psycopg://postgres:postgres@localhost:55432/uniaudit"
    app_db_password: str = "uniaudit_app"
    redis_url: str = "redis://localhost:56379/0"
    celery_eager: bool = False

    # Secrets : jamais dans Git (voir .env.example)
    session_secret: str = Field(default="dev-only-change-me-0123456789abcdef", min_length=32)
    secrets_key: str = ""  # clé Fernet des secrets cibles, hors base
    ip_pseudonymization_salt: str = "dev-salt"

    library_path: Path = REPO_ROOT / "library"
    storage_dir: Path = REPO_ROOT / "storage"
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

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    if s.is_prod and (s.session_secret.startswith("dev-") or not s.secrets_key or not s.cookie_secure
                      or s.ip_pseudonymization_salt == "dev-salt"):
        raise RuntimeError("configuration de production incomplète : secrets et cookie_secure obligatoires")
    return s

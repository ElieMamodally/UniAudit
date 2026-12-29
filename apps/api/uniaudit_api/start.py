"""Démarrage d'un hébergement à un seul service (Render gratuit) : `python -m uniaudit_api.start`.

Le plan gratuit n'offre ni commande de pré-déploiement ni shell. Ce lanceur applique donc les
migrations, sélectionne le rôle PostgreSQL le moins privilégié disponible, crée le premier
administrateur, puis remplace son propre processus par uvicorn.
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys

import psycopg
from psycopg import sql

from .config import Settings, _derive_app_db_url, get_settings

log = logging.getLogger("uniaudit.start")


def _dsn(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://", 1)


def select_app_role(s: Settings) -> str | None:
    """URL du rôle applicatif s'il existe et n'a aucun privilège de contournement, sinon None."""
    if s.app_db_password in ("", "uniaudit_app"):
        return None
    url = _derive_app_db_url(s.database_admin_url, s.app_db_password, s.app_db_user)
    try:
        with psycopg.connect(_dsn(s.database_admin_url), autocommit=True, connect_timeout=15) as c:
            c.execute(sql.SQL("ALTER ROLE {} WITH PASSWORD {}").format(
                sql.Identifier(s.app_db_user), sql.Literal(s.app_db_password)))
        with psycopg.connect(_dsn(url), connect_timeout=15) as c:
            row = c.execute("select rolsuper or rolbypassrls from pg_roles where rolname = current_user").fetchone()
        return url if row == (False,) else None
    except psycopg.Error as exc:
        log.warning("rôle applicatif indisponible (%s)", exc.__class__.__name__)
        return None


def bootstrap(s: Settings) -> None:
    """Synchronise la bibliothèque et crée l'administrateur plateforme s'il n'en existe aucun."""
    from sqlalchemy import select

    from .db import session_scope
    from .models import User
    from .security import check_password_policy, hash_password
    from .services.library_service import sync_definitions

    with session_scope(platform=True) as db:
        sync_definitions(db)
        if db.scalar(select(User.id).where(User.is_platform_admin).limit(1)) is not None:
            return
        email = s.bootstrap_admin_email.strip().lower()
        if not email or not s.bootstrap_admin_password:
            log.warning("aucun administrateur : renseigner UNIAUDIT_BOOTSTRAP_ADMIN_EMAIL et _PASSWORD")
            return
        check_password_policy(s.bootstrap_admin_password, email)
        db.add(User(email=email, full_name="Administrateur plateforme", is_platform_admin=True,
                    password_hash=hash_password(s.bootstrap_admin_password)))
        log.info("administrateur plateforme créé")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True)
    raw = Settings()
    app_url = select_app_role(raw)
    if app_url:
        os.environ["UNIAUDIT_DATABASE_URL"] = app_url
        os.environ["UNIAUDIT_ALLOW_SINGLE_ROLE"] = "false"
        log.info("base de données : rôle applicatif dédié")
    else:
        log.warning("base de données : rôle unique de l'hébergeur, RLS FORCE actif")
    get_settings.cache_clear()
    bootstrap(get_settings())
    # Le processus exposé au réseau n'a besoin ni du compte propriétaire ni du mot de passe initial
    for key in ("UNIAUDIT_BOOTSTRAP_ADMIN_PASSWORD", *(["UNIAUDIT_DATABASE_ADMIN_URL", "UNIAUDIT_APP_DB_PASSWORD"]
                                                        if app_url else [])):
        os.environ.pop(key, None)
    port = os.environ.get("PORT", "10000")
    os.execv(sys.executable, [sys.executable, "-m", "uvicorn", "uniaudit_api.main:app", "--host", "0.0.0.0",  # noqa: S104,S606
                              "--port", port, "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"])


if __name__ == "__main__":
    main()

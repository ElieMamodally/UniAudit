"""Connexion PostgreSQL et contexte d'isolation multi-organisation.

Le contexte (organisation active, utilisateur, mode plateforme) est stocké dans
`session.info` et poussé dans PostgreSQL au début de CHAQUE transaction via
`set_config(..., true)`. Les politiques RLS (migrations/rls.sql) s'appuient dessus :
même une requête qui oublierait le filtre applicatif ne voit que son organisation.
"""
from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import get_settings


class Base(DeclarativeBase):
    pass


_engine = None
_SessionLocal: sessionmaker[Session] | None = None


def get_engine():
    global _engine, _SessionLocal
    if _engine is None:
        _engine = create_engine(get_settings().database_url, pool_pre_ping=True, future=True)
        _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)
    return _engine


def reset_engine() -> None:
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine, _SessionLocal = None, None


@event.listens_for(Session, "after_begin")
def _push_tenant_context(session: Session, transaction, connection) -> None:
    org = session.info.get("org_id")
    user = session.info.get("user_id")
    platform = session.info.get("platform", False)
    connection.exec_driver_sql(
        "select set_config('app.current_org', %s, true), set_config('app.user_id', %s, true),"
        " set_config('app.platform', %s, true)",
        (str(org) if org else "", str(user) if user else "", "on" if platform else "off"),
    )


def new_session(org_id: uuid.UUID | None = None, user_id: uuid.UUID | None = None,
                platform: bool = False) -> Session:
    get_engine()
    assert _SessionLocal is not None
    s = _SessionLocal()
    set_context(s, org_id, user_id, platform)
    return s


def set_context(s: Session, org_id: uuid.UUID | None = None, user_id: uuid.UUID | None = None,
                platform: bool | None = None) -> None:
    """Change le contexte ; la transaction en cours est validée pour que le nouveau
    contexte s'applique dès la transaction suivante."""
    if s.in_transaction():
        s.commit()
    s.info["org_id"] = org_id
    s.info["user_id"] = user_id
    if platform is not None:
        s.info["platform"] = platform


@contextmanager
def session_scope(org_id=None, user_id=None, platform=False) -> Iterator[Session]:
    s = new_session(org_id, user_id, platform)
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()

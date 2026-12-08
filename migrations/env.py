"""Alembic : migrations exécutées avec le rôle propriétaire (UNIAUDIT_DATABASE_ADMIN_URL)."""
from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine

from uniaudit_api import models  # noqa: F401 - enregistre les tables
from uniaudit_api.config import get_settings
from uniaudit_api.db import Base

if context.config.config_file_name:
    fileConfig(context.config.config_file_name)
target_metadata = Base.metadata


def run_migrations_online() -> None:
    url = context.config.attributes.get("url") or get_settings().database_admin_url
    engine = create_engine(url)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


run_migrations_online()

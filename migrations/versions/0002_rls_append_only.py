"""Rôle applicatif, Row Level Security, tables en ajout seul et purge contrôlée.

Revision ID: 0002
Revises: 0001
"""
from pathlib import Path

from alembic import op

from uniaudit_api.config import get_settings

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    sql = (Path(__file__).resolve().parents[1] / "rls.sql").read_text(encoding="utf-8")
    password = get_settings().app_db_password.replace("'", "''")
    sql = sql.replace(":'app_password'", f"'{password}'")
    raw = op.get_bind().connection.driver_connection
    with raw.cursor() as cur:  # requête simple : aucun paramètre interprété
        cur.execute(sql)


def downgrade() -> None:
    raw = op.get_bind().connection.driver_connection
    with raw.cursor() as cur:
        cur.execute("DROP TRIGGER IF EXISTS evidence_append_only ON evidence;"
                    "DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs;"
                    "DROP FUNCTION IF EXISTS uniaudit_purge(uuid, timestamptz);")

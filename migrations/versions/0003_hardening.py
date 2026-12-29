"""Anti-rejeu TOTP, échéance des accès invités et PDF en base (hébergeurs sans disque).

Revision ID: 0003
Revises: 0002
"""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("mfa_last_step", sa.BigInteger(), nullable=True))
    op.add_column("one_time_tokens", sa.Column("membership_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("reports", sa.Column("content", sa.LargeBinary(), nullable=True))


def downgrade() -> None:
    op.drop_column("reports", "content")
    op.drop_column("one_time_tokens", "membership_expires_at")
    op.drop_column("users", "mfa_last_step")

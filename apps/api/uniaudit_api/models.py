"""Modèle de données (CDC §9). Toute table métier porte organization_id (RLS)."""
from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base

J = JSONB().with_variant(JSON(), "sqlite")


def uid() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


def org_fk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), index=True)


def created() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now())


# --- Organisations, utilisateurs, accès -------------------------------------
class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[uuid.UUID] = uid()
    name: Mapped[str] = mapped_column(String(200))
    sector: Mapped[str] = mapped_column(String(50), default="pme")
    profile_code: Mapped[str] = mapped_column(String(50), default="pme")
    thresholds: Mapped[dict | None] = mapped_column(J, nullable=True)  # surcharge des seuils du profil
    retention_days: Mapped[int] = mapped_column(Integer, default=365)
    status: Mapped[str] = mapped_column(String(20), default="active")  # active | suspended
    alert_emails: Mapped[list] = mapped_column(J, default=list)
    scan_window: Mapped[dict | None] = mapped_column(J, nullable=True)  # {"start": "01:00", "end": "05:00"}
    created_at: Mapped[datetime] = created()


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = uid()
    email: Mapped[str] = mapped_column(String(320), unique=True)
    full_name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    mfa_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_last_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)  # anti-rejeu du code TOTP
    is_platform_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = created()


class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("user_id", "organization_id"),)
    id: Mapped[uuid.UUID] = uid()
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"))
    organization_id: Mapped[uuid.UUID] = org_fk()
    role: Mapped[str] = mapped_column(String(30))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = created()
    user: Mapped[User] = relationship(lazy="joined")


class UserSession(Base):
    __tablename__ = "user_sessions"
    id: Mapped[uuid.UUID] = uid()
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
                                               index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    mfa_ok: Mapped[bool] = mapped_column(Boolean, default=False)
    ip_pseudo: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = created()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OneTimeToken(Base):
    """Lien à usage unique : réinitialisation de mot de passe ou invitation."""
    __tablename__ = "one_time_tokens"
    id: Mapped[uuid.UUID] = uid()
    purpose: Mapped[str] = mapped_column(String(20))  # password_reset | invitation
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
                                                      nullable=True)
    organization_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    role: Mapped[str | None] = mapped_column(String(30), nullable=True)
    membership_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = created()


class AuditLog(Base):
    """Journal append-only (trigger + REVOKE) ; IP pseudonymisée."""
    __tablename__ = "audit_logs"
    # Pas de RETURNING : l'insertion ne doit pas dépendre de la politique RLS de lecture
    __table_args__ = {"implicit_returning": False}
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    organization_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True, index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    action: Mapped[str] = mapped_column(String(80))
    object_type: Mapped[str | None] = mapped_column(String(50), nullable=True)
    object_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detail: Mapped[dict] = mapped_column(J, default=dict)
    ip_pseudo: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = created()


# --- Actifs et services ------------------------------------------------------
class Service(Base):
    __tablename__ = "services"
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    criticality: Mapped[int] = mapped_column(Integer, default=3)
    tags: Mapped[list] = mapped_column(J, default=list)  # internet_exposed, payment, personal_data
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = created()


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    type: Mapped[str] = mapped_column(String(20))  # server | website | application
    name: Mapped[str] = mapped_column(String(200))
    address: Mapped[str] = mapped_column(String(500))
    technology: Mapped[str] = mapped_column(String(100), default="")
    criticality: Mapped[int] = mapped_column(Integer, default=3)
    owner: Mapped[str] = mapped_column(String(200), default="")
    environment: Mapped[str] = mapped_column(String(20), default="production")
    params: Mapped[dict] = mapped_column(J, default=dict)  # paramètres propres à la cible
    ownership_status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|validated|expired
    ownership_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ownership_domain: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ssh_host_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = created()

    @property
    def engine_target(self) -> str:
        return "linux" if self.type == "server" else "web"


class ServiceAsset(Base):
    __tablename__ = "service_assets"
    service_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("services.id", ondelete="CASCADE"),
                                                  primary_key=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"),
                                                primary_key=True)
    organization_id: Mapped[uuid.UUID] = org_fk()
    role: Mapped[str] = mapped_column(String(30), default="frontend")  # frontend | hosting | database


class OwnershipValidation(Base):
    __tablename__ = "ownership_validations"
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"),
                                                index=True)
    method: Mapped[str] = mapped_column(String(20))  # dns_txt | http_file
    domain: Mapped[str] = mapped_column(String(255))
    token_hash: Mapped[str] = mapped_column(String(64))  # le jeton n'est jamais stocké en clair
    token_hint: Mapped[str] = mapped_column(String(12))
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = created()
    token_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    validated_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class TargetCredential(Base):
    __tablename__ = "target_credentials"
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"),
                                                index=True)
    access_level: Mapped[str] = mapped_column(String(20))  # test_account | ssh_readonly | org_data
    secret_enc: Mapped[str] = mapped_column(Text)  # Fernet, clé hors base
    label: Mapped[str] = mapped_column(String(200), default="")  # description non sensible (ex. utilisateur)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = created()
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_check_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)


# --- Contrôles ---------------------------------------------------------------
class ControlDefinition(Base):
    """Copie versionnée des fiches YAML (référentiel global, sans organization_id)."""
    __tablename__ = "control_definitions"
    __table_args__ = (UniqueConstraint("code", "version"),)
    id: Mapped[uuid.UUID] = uid()
    code: Mapped[str] = mapped_column(String(20), index=True)
    version: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(300))
    target: Mapped[str] = mapped_column(String(10))
    access_level: Mapped[str] = mapped_column(String(20))
    severity: Mapped[int] = mapped_column(Integer)
    weight: Mapped[int] = mapped_column(Integer)
    mvp: Mapped[bool] = mapped_column(Boolean, default=False)
    definition: Mapped[dict] = mapped_column(J)
    definition_sha256: Mapped[str] = mapped_column(String(64))
    is_current: Mapped[bool] = mapped_column(Boolean, default=True)
    synced_at: Mapped[datetime] = created()


class OrgControlOverride(Base):
    __tablename__ = "org_control_overrides"
    __table_args__ = (UniqueConstraint("organization_id", "control_code"),)
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    control_code: Mapped[str] = mapped_column(String(20))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    weight: Mapped[int | None] = mapped_column(Integer, nullable=True)
    justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    updated_at: Mapped[datetime] = created()


# --- Exécutions, résultats, preuves -----------------------------------------
class Schedule(Base):
    __tablename__ = "schedules"
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    name: Mapped[str] = mapped_column(String(200))
    cron: Mapped[str] = mapped_column(String(100))
    asset_ids: Mapped[list | None] = mapped_column(J, nullable=True)  # None = tous les actifs validés
    target_type: Mapped[str | None] = mapped_column(String(10), nullable=True)  # linux | web | None
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = created()


class AuditRun(Base):
    __tablename__ = "audit_runs"
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    trigger: Mapped[str] = mapped_column(String(20))  # manual | scheduled | retest | dry_run
    status: Mapped[str] = mapped_column(String(20), default="queued")
    # queued | running | completed | partial | failed | cancelled
    requested_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    schedule_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    asset_ids: Mapped[list] = mapped_column(J, default=list)
    control_codes: Mapped[list | None] = mapped_column(J, nullable=True)  # re-test ciblé
    progress_done: Mapped[int] = mapped_column(Integer, default=0)
    progress_total: Mapped[int] = mapped_column(Integer, default=0)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[dict] = mapped_column(J, default=dict)
    created_at: Mapped[datetime] = created()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Result(Base):
    __tablename__ = "results"
    __table_args__ = (Index("ix_results_org_asset_date", "organization_id", "asset_id", "checked_at"),)
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("audit_runs.id", ondelete="CASCADE"),
                                              index=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"))
    control_code: Mapped[str] = mapped_column(String(20))
    control_version: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(20))
    observed_value: Mapped[dict | list | str | int | None] = mapped_column(J, nullable=True)
    method: Mapped[str] = mapped_column(Text, default="")
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    access_level: Mapped[str] = mapped_column(String(20))
    severity: Mapped[int] = mapped_column(Integer)
    weight: Mapped[int] = mapped_column(Integer)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)


class Evidence(Base):
    """Preuve immuable : contenu canonique + SHA-256 (ajout seul)."""
    __tablename__ = "evidence"
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    result_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("results.id", ondelete="CASCADE"),
                                                 unique=True)
    content: Mapped[dict] = mapped_column(J)
    sha256: Mapped[str] = mapped_column(String(64))
    legal_hold: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = created()


# --- Écarts, constats, tickets, corrélations ---------------------------------
class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("uq_findings_active", "asset_id", "control_code", unique=True,
              postgresql_where=text("state <> 'closed'")),
    )
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"))
    control_code: Mapped[str] = mapped_column(String(20))
    state: Mapped[str] = mapped_column(String(20), default="open")  # open|persistent|to_verify|closed|reopened
    severity: Mapped[int] = mapped_column(Integer)
    priority: Mapped[str] = mapped_column(String(10))  # low | medium | high | critical
    opened_at: Mapped[datetime] = created()
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    consecutive_compliant: Mapped[int] = mapped_column(Integer, default=0)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    reopen_count: Mapped[int] = mapped_column(Integer, default=0)
    last_result_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    # Constat (situation, critère, risque, recommandation)
    situation: Mapped[str] = mapped_column(Text, default="")
    criterion: Mapped[str] = mapped_column(Text, default="")
    risk: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    auto_generated: Mapped[bool] = mapped_column(Boolean, default=True)
    validated_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retest_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FindingEvent(Base):
    __tablename__ = "finding_events"
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    finding_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"),
                                                  index=True)
    event: Mapped[str] = mapped_column(String(30))  # detected|persisted|to_verify|closed|reopened|comment|...
    from_state: Mapped[str | None] = mapped_column(String(20), nullable=True)
    to_state: Mapped[str | None] = mapped_column(String(20), nullable=True)
    run_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = created()


class Ticket(Base):
    __tablename__ = "tickets"
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    number: Mapped[int] = mapped_column(Integer)
    finding_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"),
                                                  unique=True)
    system: Mapped[str] = mapped_column(String(20), default="internal")
    external_ref: Mapped[str | None] = mapped_column(String(100), nullable=True)
    title: Mapped[str] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(20), default="open")  # open|in_progress|fixed|to_verify|closed
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    created_at: Mapped[datetime] = created()
    updated_at: Mapped[datetime] = created()


class TicketComment(Base):
    __tablename__ = "ticket_comments"
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    ticket_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tickets.id", ondelete="CASCADE"),
                                                 index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = created()


class Correlation(Base):
    __tablename__ = "correlations"
    __table_args__ = (Index("uq_correlation_active", "service_id", "rule_code", unique=True,
                            postgresql_where=text("state <> 'resolved'")),)
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    service_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("services.id", ondelete="CASCADE"))
    rule_code: Mapped[str] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(10))
    justification: Mapped[str] = mapped_column(Text)
    finding_ids: Mapped[list] = mapped_column(J, default=list)
    state: Mapped[str] = mapped_column(String(20), default="active")  # active|confirmed|contested|resolved
    detected_at: Mapped[datetime] = created()
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    review_comment: Mapped[str | None] = mapped_column(Text, nullable=True)


# --- Scores et rapports ------------------------------------------------------
class ScoreSnapshot(Base):
    __tablename__ = "scores"
    __table_args__ = (Index("ix_scores_scope", "organization_id", "scope", "scope_id", "computed_at"),)
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    scope: Mapped[str] = mapped_column(String(15))  # asset | service | organization
    scope_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True))
    run_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    computed_at: Mapped[datetime] = created()
    value: Mapped[float | None] = mapped_column(Float, nullable=True)
    verified: Mapped[int] = mapped_column(Integer, default=0)
    applicable: Mapped[int] = mapped_column(Integer, default=0)
    coverage: Mapped[float | None] = mapped_column(Float, nullable=True)
    capped: Mapped[bool] = mapped_column(Boolean, default=False)
    band: Mapped[str] = mapped_column(String(15))


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[uuid.UUID] = uid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    type: Mapped[str] = mapped_column(String(20))  # executive | technical | audit | external
    title: Mapped[str] = mapped_column(String(300))
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    file_path: Mapped[str] = mapped_column(String(500))  # vide si le PDF est en base
    content: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, deferred=True)
    sha256: Mapped[str] = mapped_column(String(64))
    coverage: Mapped[dict] = mapped_column(J, default=dict)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = created()


TENANT_TABLES = [
    "organizations", "memberships", "services", "assets", "service_assets", "ownership_validations",
    "target_credentials", "org_control_overrides", "schedules", "audit_runs", "results", "evidence",
    "findings", "finding_events", "tickets", "ticket_comments", "correlations", "scores", "reports", "audit_logs",
]

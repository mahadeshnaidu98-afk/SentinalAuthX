"""
SQLAlchemy 2.0 ORM domain models mapping directly to Supabase PostgreSQL schema.
Compatible with PostgreSQL (production) and SQLite (in-memory test mode).
"""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    Numeric,
    String,
    Text,
    JSON,
    UniqueConstraint,
)
from sqlalchemy.types import TypeDecorator
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import relationship

from app.db.base import Base


class GUID(TypeDecorator):
    """Platform-independent GUID type.
    Uses PostgreSQL's native UUID type, otherwise uses String(64) for SQLite.
    """
    impl = String(64)
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(PG_UUID(as_uuid=False))
        return dialect.type_descriptor(String(64))

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return str(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return str(value)


def generate_uuid() -> str:
    return str(uuid.uuid4())


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class OrganizationDB(Base):
    __tablename__ = "organizations"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    name = Column(String(120), nullable=False)
    created_by = Column(GUID(), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    members = relationship("OrganizationMemberDB", back_populates="organization", cascade="all, delete-orphan")
    login_events = relationship("LoginEventDB", back_populates="organization")
    risk_assessments = relationship("RiskAssessmentDB", back_populates="organization")
    security_policies = relationship("SecurityPolicyDB", back_populates="organization")


class OrganizationMemberDB(Base):
    __tablename__ = "organization_members"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(GUID(), nullable=False)
    role = Column(String(20), nullable=False)  # 'owner', 'admin', 'analyst', 'viewer'
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    organization = relationship("OrganizationDB", back_populates="members")
    __table_args__ = (UniqueConstraint("organization_id", "user_id", name="uq_organization_members"),)


class LoginEventDB(Base):
    __tablename__ = "login_events"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True)
    protected_app_id = Column(GUID(), nullable=True)
    user_id = Column(GUID(), nullable=True)
    user_email = Column(String(255), nullable=True, index=True)
    ip_address = Column(String(45), nullable=True, index=True)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    country_code = Column(String(10), nullable=True)
    city = Column(String(100), nullable=True)
    device = Column(JSON, nullable=False, default=dict)
    location = Column(JSON, nullable=False, default=dict)
    status = Column(String(20), nullable=False)  # 'SUCCESS', 'CHALLENGED', 'FLAGGED', 'BLOCKED', 'FAILED'
    is_simulated = Column(Boolean, nullable=False, default=False, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    organization = relationship("OrganizationDB", back_populates="login_events")
    risk_assessment = relationship("RiskAssessmentDB", back_populates="login_event", uselist=False, cascade="all, delete-orphan")


class RiskAssessmentDB(Base):
    __tablename__ = "risk_assessments"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True)
    login_event_id = Column(GUID(), ForeignKey("login_events.id", ondelete="CASCADE"), nullable=True, unique=True)
    risk_score = Column(Integer, nullable=False)  # 0 - 100
    severity = Column(String(20), nullable=False)  # 'low', 'medium', 'high', 'critical'
    recommended_action = Column(String(30), nullable=False)  # 'ALLOW', 'STEP_UP_CHALLENGE', 'FLAG_FOR_REVIEW', 'BLOCK'
    triggered_factors = Column(JSON, nullable=False, default=list)
    explanation = Column(Text, nullable=True)
    is_simulated = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    organization = relationship("OrganizationDB", back_populates="risk_assessments")
    login_event = relationship("LoginEventDB", back_populates="risk_assessment")


class SecurityPolicyDB(Base):
    __tablename__ = "security_policies"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(150), nullable=False)
    description = Column(Text, nullable=True)
    is_enabled = Column(Boolean, nullable=False, default=True)
    enforcement_mode = Column(String(20), nullable=False, default="ENFORCE")  # 'ENFORCE', 'MONITOR', 'DISABLED'
    configuration = Column(JSON, nullable=False, default=dict)
    created_by = Column(GUID(), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    organization = relationship("OrganizationDB", back_populates="security_policies")


class AuditLogDB(Base):
    __tablename__ = "audit_logs"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True)
    actor_id = Column(GUID(), nullable=True)
    action = Column(String(100), nullable=False)
    resource_type = Column(String(50), nullable=False)
    resource_id = Column(String(100), nullable=True)
    details = Column(JSON, nullable=False, default=dict)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class TrustedDeviceDB(Base):
    __tablename__ = "trusted_devices"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(GUID(), nullable=True)
    device_id = Column(String(128), nullable=False)
    device_name = Column(String(150), nullable=False)
    browser = Column(String(80), nullable=False)
    os = Column(String(80), nullable=False)
    ip_address = Column(String(45), nullable=True)
    is_trusted = Column(Boolean, nullable=False, default=True)
    last_used_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    __table_args__ = (UniqueConstraint("organization_id", "user_id", "device_id", name="uq_trusted_devices_org_user_dev"),)


class SecurityAlertDB(Base):
    __tablename__ = "security_alerts"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    login_event_id = Column(GUID(), ForeignKey("login_events.id", ondelete="CASCADE"), nullable=True)
    user_email = Column(String(255), nullable=False)
    alert_type = Column(String(40), nullable=False)
    severity = Column(String(20), nullable=False)  # 'low', 'medium', 'high', 'critical'
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    status = Column(String(30), nullable=False, default="new")  # 'new', 'investigating', 'resolved', 'dismissed'
    assigned_to = Column(GUID(), nullable=True)
    resolution_notes = Column(Text, nullable=True)
    is_resolved = Column(Boolean, nullable=False, default=False)
    resolved_by = Column(GUID(), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class ProtectedAppDB(Base):
    __tablename__ = "protected_apps"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(100), nullable=False)
    app_type = Column(String(50), nullable=False)  # 'web_app', 'api_service', 'sso_saml', 'oidc_client', 'internal_portal'
    app_metadata = Column("metadata", JSON, nullable=False, default=dict)
    client_id = Column(String(128), unique=True, nullable=True, index=True)
    client_secret_hash = Column(String(256), nullable=True)
    allowed_callback_urls = Column(JSON, nullable=False, default=list)
    is_active = Column(Boolean, nullable=False, default=True)
    created_by = Column(GUID(), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    organization = relationship("OrganizationDB")
    __table_args__ = (UniqueConstraint("organization_id", "id", name="uq_protected_apps_org_id"),)


class OAuthAuthorizationCodeDB(Base):
    __tablename__ = "oauth_authorization_codes"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    code = Column(String(128), unique=True, nullable=False, index=True)
    client_id = Column(String(128), nullable=False, index=True)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(GUID(), nullable=False)
    redirect_uri = Column(Text, nullable=False)
    code_challenge = Column(String(256), nullable=False)
    code_challenge_method = Column(String(32), nullable=False, default="S256")
    session_binding = Column(String(64), nullable=False)
    risk_score = Column(Integer, nullable=False, default=0)
    recommended_action = Column(String(30), nullable=False, default="ALLOW")
    login_event_id = Column(GUID(), ForeignKey("login_events.id", ondelete="SET NULL"), nullable=True)
    is_consumed = Column(Boolean, nullable=False, default=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class MFARecoveryCodeDB(Base):
    __tablename__ = "mfa_recovery_codes"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(GUID(), nullable=False)
    code_hash = Column(String(256), nullable=False)
    is_used = Column(Boolean, nullable=False, default=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class AccountLockoutDB(Base):
    __tablename__ = "account_lockouts"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(GUID(), nullable=False)
    user_email = Column(String(255), nullable=False)
    failed_attempts = Column(Integer, nullable=False, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    __table_args__ = (UniqueConstraint("organization_id", "user_id", name="uq_account_lockout_org_user"),)


class AuthChallengeDB(Base):
    __tablename__ = "auth_challenges"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(GUID(), nullable=False)
    login_event_id = Column(GUID(), ForeignKey("login_events.id", ondelete="SET NULL"), nullable=True)
    challenge_type = Column(String(40), nullable=False, default="TOTP")
    secret = Column(String(128), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    attempts = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=3)
    is_verified = Column(Boolean, nullable=False, default=False)
    is_consumed = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class SentinelGrantDB(Base):
    __tablename__ = "sentinel_grants"

    id = Column(GUID(), primary_key=True, default=generate_uuid)
    organization_id = Column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(GUID(), nullable=False)
    login_event_id = Column(GUID(), ForeignKey("login_events.id", ondelete="SET NULL"), nullable=True)
    session_binding = Column(String(64), nullable=False)
    risk_score = Column(Integer, nullable=False)
    recommended_action = Column(String(30), nullable=False)
    status = Column(String(20), nullable=False, default="APPROVED")  # 'APPROVED', 'REVOKED', 'EXPIRED'
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


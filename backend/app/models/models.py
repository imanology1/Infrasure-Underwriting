"""SQLAlchemy database models for the Internet Risk Intelligence Platform."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import relationship

from app.core.database import Base


def utcnow():
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Account & User
# ---------------------------------------------------------------------------


class Organization(Base):
    """Insurance company or brokerage that subscribes to the platform."""

    __tablename__ = "organizations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(255), nullable=False)
    tier = Column(
        Enum("starter", "enterprise", name="org_tier"), default="starter"
    )
    max_assessments_per_year = Column(Integer, default=500)
    assessments_used = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    users = relationship("User", back_populates="organization")
    assessments = relationship("Assessment", back_populates="organization")


class User(Base):
    """Individual user account within an organization."""

    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = Column(String(255), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255), nullable=False)
    role = Column(
        Enum("admin", "underwriter", "portfolio_manager", name="user_role"),
        default="underwriter",
    )
    is_active = Column(Boolean, default=True)
    organization_id = Column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False
    )
    created_at = Column(DateTime(timezone=True), default=utcnow)
    last_login = Column(DateTime(timezone=True), nullable=True)

    organization = relationship("Organization", back_populates="users")
    assessments = relationship("Assessment", back_populates="created_by_user")


# ---------------------------------------------------------------------------
# Risk Assessment
# ---------------------------------------------------------------------------


class Assessment(Base):
    """A single on-demand risk assessment for a target company domain."""

    __tablename__ = "assessments"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    domain = Column(String(255), nullable=False, index=True)
    company_name = Column(String(255), nullable=True)
    industry = Column(String(128), nullable=True)

    # Overall score (0-100)
    resilience_score = Column(Float, nullable=True)

    # Category sub-scores (0-100 each)
    dependency_diversity_score = Column(Float, nullable=True)
    spof_risk_score = Column(Float, nullable=True)
    geographic_distribution_score = Column(Float, nullable=True)
    historical_outage_score = Column(Float, nullable=True)
    routing_health_score = Column(Float, nullable=True)

    # Raw infrastructure findings stored as JSON
    infrastructure_data = Column(JSONB, nullable=True)
    spof_findings = Column(JSONB, nullable=True)
    outage_history = Column(JSONB, nullable=True)

    status = Column(
        Enum("pending", "running", "completed", "failed", name="assessment_status"),
        default="pending",
    )
    error_message = Column(Text, nullable=True)

    # Relationships
    organization_id = Column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False
    )
    created_by = Column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    created_at = Column(DateTime(timezone=True), default=utcnow)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    organization = relationship("Organization", back_populates="assessments")
    created_by_user = relationship("User", back_populates="assessments")


# ---------------------------------------------------------------------------
# Reference / Lookup Data
# ---------------------------------------------------------------------------


class ProviderProfile(Base):
    """Known CDN, cloud, and DNS provider metadata used by the scoring engine."""

    __tablename__ = "provider_profiles"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(255), nullable=False, unique=True)
    provider_type = Column(
        Enum("cdn", "cloud", "dns", "transit", name="provider_type"),
        nullable=False,
    )
    # CIDR prefixes, ASN ranges, nameserver patterns, etc.
    identification_rules = Column(JSONB, nullable=False, default=dict)
    reliability_rating = Column(Float, nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class OutageEvent(Base):
    """Historical internet outage events used for exposure scoring."""

    __tablename__ = "outage_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title = Column(String(512), nullable=False)
    description = Column(Text, nullable=True)
    affected_provider = Column(String(255), nullable=True)
    affected_region = Column(String(128), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=False)
    ended_at = Column(DateTime(timezone=True), nullable=True)
    severity = Column(
        Enum("minor", "moderate", "major", "catastrophic", name="outage_severity"),
        nullable=False,
        default="moderate",
    )
    source_url = Column(String(1024), nullable=True)
    extra_data = Column(JSONB, nullable=True)

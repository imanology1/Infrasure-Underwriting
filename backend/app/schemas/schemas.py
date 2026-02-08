"""Pydantic request/response schemas."""

from datetime import datetime
from uuid import UUID

import re
from enum import Enum as PyEnum

from pydantic import BaseModel, EmailStr, Field, field_validator


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


# ---------------------------------------------------------------------------
# User
# ---------------------------------------------------------------------------


class UserRole(str, PyEnum):
    admin = "admin"
    underwriter = "underwriter"
    portfolio_manager = "portfolio_manager"


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(min_length=1, max_length=255)
    role: UserRole = UserRole.underwriter


class UserResponse(BaseModel):
    id: UUID
    email: str
    full_name: str
    role: str
    is_active: bool
    organization_id: UUID
    created_at: datetime

    model_config = {"from_attributes": True}


# ---------------------------------------------------------------------------
# Organization
# ---------------------------------------------------------------------------


class OrganizationCreate(BaseModel):
    name: str
    tier: str = "starter"


class OrganizationResponse(BaseModel):
    id: UUID
    name: str
    tier: str
    max_assessments_per_year: int
    assessments_used: int
    created_at: datetime

    model_config = {"from_attributes": True}


# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------


_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,}$"
)

ALLOWED_SORT_COLUMNS = {
    "created_at", "resilience_score", "domain", "company_name", "industry",
}


class AssessmentRequest(BaseModel):
    """Body for requesting a new on-demand risk assessment."""

    domain: str = Field(
        ..., description="Primary domain of the company to assess (e.g. example.com)"
    )
    company_name: str | None = Field(None, max_length=255)
    industry: str | None = None

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, v: str) -> str:
        v = v.lower().strip()
        # Strip protocol if provided
        if "://" in v:
            v = v.split("://", 1)[1]
        # Strip trailing path
        v = v.split("/")[0]
        if not _DOMAIN_RE.match(v):
            raise ValueError(
                "Invalid domain format. Provide a bare domain like 'example.com'."
            )
        return v


class InfrastructureDependency(BaseModel):
    provider_name: str
    provider_type: str  # cdn, cloud, dns, transit
    details: dict = {}


class SPOFinding(BaseModel):
    category: str
    description: str
    severity: str  # low, medium, high, critical
    affected_provider: str | None = None


class AssessmentSummary(BaseModel):
    id: UUID
    domain: str
    company_name: str | None
    resilience_score: float | None
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AssessmentDetail(BaseModel):
    id: UUID
    domain: str
    company_name: str | None
    industry: str | None

    resilience_score: float | None
    dependency_diversity_score: float | None
    spof_risk_score: float | None
    geographic_distribution_score: float | None
    historical_outage_score: float | None
    routing_health_score: float | None

    infrastructure_data: dict | None
    spof_findings: list | None
    outage_history: list | None

    status: str
    error_message: str | None
    created_at: datetime
    completed_at: datetime | None

    organization_id: UUID
    created_by: UUID

    model_config = {"from_attributes": True}


# ---------------------------------------------------------------------------
# Portfolio
# ---------------------------------------------------------------------------


class PortfolioSummary(BaseModel):
    total_assessments: int
    average_resilience_score: float | None
    high_risk_count: int  # score < 40
    medium_risk_count: int  # 40 <= score < 70
    low_risk_count: int  # score >= 70
    top_provider_concentrations: list[dict]


class PortfolioFilters(BaseModel):
    industry: str | None = None
    min_score: float | None = None
    max_score: float | None = None
    sort_by: str = "resilience_score"
    sort_order: str = "asc"
    page: int = 1
    page_size: int = 25

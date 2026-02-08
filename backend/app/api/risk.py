"""Accumulation risk and scenario simulation API routes."""

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.models import User
from app.services.accumulation_risk import (
    calculate_provider_concentration,
    find_correlated_groups,
    get_portfolio_risk_summary,
    simulate_provider_outage,
)

router = APIRouter(prefix="/risk", tags=["Accumulation Risk"])


class OutageSimulationRequest(BaseModel):
    provider_name: str
    duration_hours: float = 4.0


@router.get("/concentration")
def provider_concentration(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get provider concentration analysis across the portfolio.

    Shows what percentage of insured companies depend on each provider,
    sorted by concentration level. Critical for identifying systemic risk.
    """
    return calculate_provider_concentration(
        db, str(current_user.organization_id)
    )


@router.get("/correlations")
def correlation_groups(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Find groups of insured companies that share infrastructure.

    These correlation clusters represent potential correlated-claim events.
    """
    return find_correlated_groups(
        db, str(current_user.organization_id)
    )


@router.post("/simulate")
def simulate_outage(
    body: OutageSimulationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Simulate the impact of a specific provider going down.

    Returns the number of affected companies, whether they'd experience
    full outage or degradation, and an overall risk assessment.
    """
    return simulate_provider_outage(
        db=db,
        org_id=str(current_user.organization_id),
        provider_name=body.provider_name,
        outage_duration_hours=body.duration_hours,
    )


@router.get("/summary")
def portfolio_risk_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get a comprehensive portfolio risk summary.

    Combines concentration analysis, correlation detection, and
    worst-case scenario estimation into a single view for the
    Head of Cyber Risk.
    """
    return get_portfolio_risk_summary(
        db, str(current_user.organization_id)
    )

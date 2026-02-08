"""Portfolio monitoring routes for aggregate risk views."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.models import Assessment, User
from app.schemas.schemas import ALLOWED_SORT_COLUMNS, AssessmentSummary, PortfolioSummary

router = APIRouter(prefix="/portfolio", tags=["Portfolio Monitoring"])


@router.get("/summary", response_model=PortfolioSummary)
def portfolio_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return aggregate risk metrics for the organization's portfolio."""
    base = db.query(Assessment).filter(
        Assessment.organization_id == current_user.organization_id,
        Assessment.status == "completed",
    )

    total = base.count()
    avg_score = base.with_entities(
        func.avg(Assessment.resilience_score)
    ).scalar()
    high_risk = base.filter(Assessment.resilience_score < 40).count()
    medium_risk = base.filter(
        Assessment.resilience_score >= 40, Assessment.resilience_score < 70
    ).count()
    low_risk = base.filter(Assessment.resilience_score >= 70).count()

    # Compute provider concentration from infrastructure_data JSON
    provider_counts: dict[str, int] = {}
    assessments = base.all()
    for a in assessments:
        if not a.infrastructure_data:
            continue
        for dep in a.infrastructure_data.get("dependencies", []):
            name = dep.get("provider_name", "Unknown")
            provider_counts[name] = provider_counts.get(name, 0) + 1

    top_concentrations = sorted(
        [{"provider": k, "count": v, "pct": round(v / total * 100, 1) if total else 0}
         for k, v in provider_counts.items()],
        key=lambda x: x["count"],
        reverse=True,
    )[:10]

    return PortfolioSummary(
        total_assessments=total,
        average_resilience_score=round(avg_score, 1) if avg_score else None,
        high_risk_count=high_risk,
        medium_risk_count=medium_risk,
        low_risk_count=low_risk,
        top_provider_concentrations=top_concentrations,
    )


@router.get("/assessments", response_model=list[AssessmentSummary])
def portfolio_assessments(
    industry: str | None = None,
    min_score: float | None = None,
    max_score: float | None = None,
    sort_by: str = "resilience_score",
    sort_order: str = "asc",
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List all portfolio assessments with filtering and sorting."""
    query = db.query(Assessment).filter(
        Assessment.organization_id == current_user.organization_id,
        Assessment.status == "completed",
    )
    if industry:
        query = query.filter(Assessment.industry == industry)
    if min_score is not None:
        query = query.filter(Assessment.resilience_score >= min_score)
    if max_score is not None:
        query = query.filter(Assessment.resilience_score <= max_score)

    if sort_by not in ALLOWED_SORT_COLUMNS:
        sort_by = "resilience_score"
    order_col = getattr(Assessment, sort_by, Assessment.resilience_score)
    if sort_order not in ("asc", "desc"):
        sort_order = "asc"
    if sort_order == "asc":
        query = query.order_by(order_col.asc())
    else:
        query = query.order_by(order_col.desc())

    return query.offset((page - 1) * page_size).limit(page_size).all()

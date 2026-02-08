"""Assessment routes: create, retrieve, and list risk assessments."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.models import Assessment, User
from app.schemas.schemas import ALLOWED_SORT_COLUMNS, AssessmentDetail, AssessmentRequest, AssessmentSummary
from app.services.assessment_runner import run_assessment

router = APIRouter(prefix="/assessments", tags=["Assessments"])


@router.post("/", response_model=AssessmentDetail, status_code=201)
def create_assessment(
    body: AssessmentRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Submit a new on-demand risk assessment for a company domain.

    The platform scans the domain's public internet infrastructure and returns
    an Internet Resilience Score (0-100) along with detailed findings.
    """
    org = current_user.organization
    if org.assessments_used >= org.max_assessments_per_year:
        raise HTTPException(
            status_code=402,
            detail="Assessment quota exhausted. Upgrade your plan or wait until the next billing period.",
        )

    assessment = Assessment(
        domain=body.domain.lower().strip(),
        company_name=body.company_name,
        industry=body.industry,
        organization_id=org.id,
        created_by=current_user.id,
        status="running",
    )
    db.add(assessment)
    db.flush()

    # Run the scoring pipeline synchronously for MVP.
    # In production this would be dispatched to a Celery worker.
    try:
        run_assessment(assessment, db)
    except Exception as exc:
        assessment.status = "failed"
        assessment.error_message = str(exc)
        db.commit()
        raise HTTPException(status_code=500, detail=f"Assessment failed: {exc}")

    org.assessments_used += 1
    db.commit()
    db.refresh(assessment)
    return assessment


@router.get("/", response_model=list[AssessmentSummary])
def list_assessments(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    industry: str | None = None,
    min_score: float | None = None,
    max_score: float | None = None,
    sort_by: str = "created_at",
    sort_order: str = "desc",
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List assessments for the current user's organization with filtering."""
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
        sort_by = "created_at"
    order_col = getattr(Assessment, sort_by, Assessment.created_at)
    if sort_order not in ("asc", "desc"):
        sort_order = "desc"
    if sort_order == "asc":
        query = query.order_by(order_col.asc())
    else:
        query = query.order_by(order_col.desc())

    results = query.offset((page - 1) * page_size).limit(page_size).all()
    return results


@router.get("/{assessment_id}", response_model=AssessmentDetail)
def get_assessment(
    assessment_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieve full details for a specific assessment."""
    assessment = (
        db.query(Assessment)
        .filter(
            Assessment.id == assessment_id,
            Assessment.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return assessment

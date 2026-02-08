"""AI Underwriting Copilot API routes."""

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.models import User
from app.services.copilot import process_copilot_query, tool_get_risk_insights

router = APIRouter(prefix="/copilot", tags=["AI Copilot"])


class CopilotQuery(BaseModel):
    query: str
    assessment_id: str | None = None


@router.post("/query")
def copilot_query(
    body: CopilotQuery,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Ask the AI copilot a natural language question about your portfolio.

    Examples:
      - "Which companies are most exposed to an AWS outage?"
      - "Show me all high-risk financial services clients"
      - "What if Cloudflare goes down for 6 hours?"
      - "Find companies similar to this one"
    """
    context = {}
    if body.assessment_id:
        context["assessment_id"] = body.assessment_id

    return process_copilot_query(
        db=db,
        org_id=str(current_user.organization_id),
        query=body.query,
        context=context,
    )


@router.get("/insights/{assessment_id}")
def get_insights(
    assessment_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get proactive risk insights for a specific assessment.

    Automatically surfaces contextual information to aid underwriting
    decisions: portfolio context, industry benchmarks, similar company
    risk patterns, and accumulation warnings.
    """
    return tool_get_risk_insights(
        db=db,
        org_id=str(current_user.organization_id),
        assessment_id=assessment_id,
    )

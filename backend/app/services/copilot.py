"""AI Underwriting Copilot — tool-use agent for natural language queries.

Provides underwriters with an intelligent assistant that can:
  - Answer natural language questions about the portfolio
  - Run scenario simulations ("what if Cloudflare goes down?")
  - Find similar companies and benchmark scores
  - Surface proactive risk insights when reviewing an assessment
  - Correlate historical patterns with claim likelihood

This module defines the tool functions the agent can call and the
orchestration logic for processing queries.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.models import Assessment
from app.services.accumulation_risk import (
    calculate_provider_concentration,
    find_correlated_groups,
    simulate_provider_outage,
)


# ---------------------------------------------------------------------------
# Tool functions (callable by the LLM agent)
# ---------------------------------------------------------------------------


def tool_search_assessments(
    db: Session,
    org_id: str,
    *,
    domain_contains: str | None = None,
    industry: str | None = None,
    min_score: float | None = None,
    max_score: float | None = None,
    provider_name: str | None = None,
    limit: int = 20,
) -> list[dict]:
    """Search assessments with flexible filters.

    Supports filtering by domain substring, industry, score range,
    and specific provider dependency.
    """
    query = db.query(Assessment).filter(
        Assessment.organization_id == org_id,
        Assessment.status == "completed",
    )

    if domain_contains:
        query = query.filter(Assessment.domain.ilike(f"%{domain_contains}%"))
    if industry:
        query = query.filter(Assessment.industry == industry)
    if min_score is not None:
        query = query.filter(Assessment.resilience_score >= min_score)
    if max_score is not None:
        query = query.filter(Assessment.resilience_score <= max_score)

    assessments = query.order_by(Assessment.resilience_score.asc()).limit(limit).all()

    results = []
    for a in assessments:
        deps = (a.infrastructure_data or {}).get("dependencies", [])
        # Filter by provider if requested
        if provider_name:
            if not any(provider_name.lower() in d.get("provider_name", "").lower() for d in deps):
                continue

        results.append({
            "id": str(a.id),
            "domain": a.domain,
            "company_name": a.company_name,
            "industry": a.industry,
            "resilience_score": a.resilience_score,
            "providers": [d["provider_name"] for d in deps],
            "spof_count": len(a.spof_findings) if a.spof_findings else 0,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        })

    return results


def tool_get_portfolio_stats(db: Session, org_id: str) -> dict:
    """Get aggregate portfolio statistics."""
    base = db.query(Assessment).filter(
        Assessment.organization_id == org_id,
        Assessment.status == "completed",
    )

    total = base.count()
    if total == 0:
        return {"total": 0, "message": "No completed assessments in portfolio."}

    avg_score = base.with_entities(func.avg(Assessment.resilience_score)).scalar()
    min_score = base.with_entities(func.min(Assessment.resilience_score)).scalar()
    max_score = base.with_entities(func.max(Assessment.resilience_score)).scalar()
    high_risk = base.filter(Assessment.resilience_score < 40).count()
    medium_risk = base.filter(
        Assessment.resilience_score >= 40, Assessment.resilience_score < 70
    ).count()
    low_risk = base.filter(Assessment.resilience_score >= 70).count()

    return {
        "total": total,
        "average_score": round(avg_score, 1) if avg_score else None,
        "min_score": round(min_score, 1) if min_score else None,
        "max_score": round(max_score, 1) if max_score else None,
        "high_risk_count": high_risk,
        "medium_risk_count": medium_risk,
        "low_risk_count": low_risk,
        "high_risk_percentage": round(high_risk / total * 100, 1),
    }


def tool_find_similar_companies(
    db: Session, org_id: str, assessment_id: str, *, top_n: int = 5
) -> list[dict]:
    """Find companies with similar infrastructure profiles.

    Similarity is based on shared providers, similar score ranges,
    and matching SPOF patterns.
    """
    target = (
        db.query(Assessment)
        .filter(Assessment.id == assessment_id, Assessment.organization_id == org_id)
        .first()
    )
    if not target:
        return []

    target_providers = {
        d["provider_name"]
        for d in (target.infrastructure_data or {}).get("dependencies", [])
    }
    target_score = target.resilience_score or 50.0

    others = (
        db.query(Assessment)
        .filter(
            Assessment.organization_id == org_id,
            Assessment.status == "completed",
            Assessment.id != assessment_id,
        )
        .all()
    )

    scored = []
    for a in others:
        their_providers = {
            d["provider_name"]
            for d in (a.infrastructure_data or {}).get("dependencies", [])
        }
        # Jaccard similarity for providers
        intersection = len(target_providers & their_providers)
        union = len(target_providers | their_providers)
        provider_similarity = intersection / union if union else 0.0

        # Score proximity (1.0 = same score, 0.0 = 100 points apart)
        score_proximity = max(0, 1 - abs((a.resilience_score or 50) - target_score) / 100)

        composite = 0.7 * provider_similarity + 0.3 * score_proximity
        scored.append((a, composite, intersection))

    scored.sort(key=lambda x: x[1], reverse=True)

    return [
        {
            "domain": a.domain,
            "company_name": a.company_name,
            "resilience_score": a.resilience_score,
            "similarity_score": round(sim * 100, 1),
            "shared_providers": shared,
            "industry": a.industry,
        }
        for a, sim, shared in scored[:top_n]
    ]


def tool_simulate_outage(
    db: Session, org_id: str, provider_name: str, duration_hours: float = 4.0
) -> dict:
    """Simulate the impact of a provider outage on the portfolio."""
    return simulate_provider_outage(db, org_id, provider_name, duration_hours)


def tool_get_risk_insights(db: Session, org_id: str, assessment_id: str) -> dict:
    """Generate proactive risk insights for a specific assessment.

    Called when an underwriter opens an assessment detail page.
    Surfaces contextual information to aid underwriting decisions.
    """
    target = (
        db.query(Assessment)
        .filter(Assessment.id == assessment_id, Assessment.organization_id == org_id)
        .first()
    )
    if not target:
        return {"error": "Assessment not found."}

    insights = []
    score = target.resilience_score or 0

    # 1. Score context
    stats = tool_get_portfolio_stats(db, org_id)
    if stats["total"] > 0 and stats["average_score"]:
        diff = score - stats["average_score"]
        if diff < -15:
            insights.append({
                "type": "warning",
                "title": "Below Portfolio Average",
                "detail": f"This company's score ({score:.0f}) is {abs(diff):.0f} points below "
                          f"the portfolio average ({stats['average_score']:.0f}).",
            })
        elif diff > 15:
            insights.append({
                "type": "positive",
                "title": "Above Portfolio Average",
                "detail": f"This company's score ({score:.0f}) is {diff:.0f} points above "
                          f"the portfolio average ({stats['average_score']:.0f}).",
            })

    # 2. Industry benchmarking
    if target.industry:
        industry_peers = (
            db.query(Assessment)
            .filter(
                Assessment.organization_id == org_id,
                Assessment.status == "completed",
                Assessment.industry == target.industry,
                Assessment.id != assessment_id,
            )
            .all()
        )
        if industry_peers:
            peer_scores = [p.resilience_score for p in industry_peers if p.resilience_score is not None]
            if peer_scores:
                median = sorted(peer_scores)[len(peer_scores) // 2]
                pct_below = sum(1 for s in peer_scores if s < score) / len(peer_scores) * 100
                insights.append({
                    "type": "info",
                    "title": "Industry Benchmark",
                    "detail": f"Among {len(peer_scores)} {target.industry} peers, "
                              f"median score is {median:.0f}. This company ranks in the "
                              f"{pct_below:.0f}th percentile.",
                })

    # 3. Similar company risk patterns
    similar = tool_find_similar_companies(db, org_id, str(target.id), top_n=3)
    low_score_similar = [s for s in similar if (s["resilience_score"] or 100) < 40]
    if low_score_similar:
        domains = ", ".join(s["domain"] for s in low_score_similar)
        insights.append({
            "type": "warning",
            "title": "Similar Companies at High Risk",
            "detail": f"{len(low_score_similar)} companies with similar infrastructure "
                      f"profiles are rated high-risk: {domains}.",
        })

    # 4. SPOF severity
    spof_count = len(target.spof_findings) if target.spof_findings else 0
    critical_spofs = [
        f for f in (target.spof_findings or []) if f.get("severity") == "critical"
    ]
    if critical_spofs:
        insights.append({
            "type": "critical",
            "title": "Critical Single Points of Failure",
            "detail": f"{len(critical_spofs)} critical SPOF(s) detected. "
                      f"A single provider failure would cause complete outage.",
        })

    # 5. Provider concentration risk
    target_providers = [
        d["provider_name"]
        for d in (target.infrastructure_data or {}).get("dependencies", [])
    ]
    concentrations = calculate_provider_concentration(db, org_id)
    for c in concentrations:
        if c["provider"] in target_providers and c["risk_level"] in ("critical", "high"):
            insights.append({
                "type": "accumulation",
                "title": f"Portfolio Accumulation: {c['provider']}",
                "detail": f"{c['percentage']}% of your portfolio depends on {c['provider']}. "
                          f"Adding this policy increases concentration risk.",
            })
            break

    return {
        "assessment_id": str(target.id),
        "domain": target.domain,
        "score": score,
        "insights": insights,
        "similar_companies": similar[:3],
        "portfolio_context": stats,
    }


# ---------------------------------------------------------------------------
# Query processor — routes natural language to tool functions
# ---------------------------------------------------------------------------

# Available tools for the agent
COPILOT_TOOLS = {
    "search_assessments": {
        "function": tool_search_assessments,
        "description": "Search and filter assessments in the portfolio",
        "parameters": ["domain_contains", "industry", "min_score", "max_score", "provider_name"],
    },
    "get_portfolio_stats": {
        "function": tool_get_portfolio_stats,
        "description": "Get aggregate portfolio statistics",
        "parameters": [],
    },
    "find_similar_companies": {
        "function": tool_find_similar_companies,
        "description": "Find companies with similar infrastructure profiles",
        "parameters": ["assessment_id", "top_n"],
    },
    "simulate_outage": {
        "function": tool_simulate_outage,
        "description": "Simulate the impact of a provider outage",
        "parameters": ["provider_name", "duration_hours"],
    },
    "get_risk_insights": {
        "function": tool_get_risk_insights,
        "description": "Get proactive risk insights for an assessment",
        "parameters": ["assessment_id"],
    },
}


def process_copilot_query(
    db: Session,
    org_id: str,
    query: str,
    context: dict | None = None,
) -> dict[str, Any]:
    """Process a natural language query from the underwriting copilot.

    Uses keyword matching to route queries to the appropriate tool.
    In production, this would be powered by an LLM with tool-use
    (e.g., Claude's tool_use API).

    Args:
        db: Database session
        org_id: Current user's organization ID
        query: Natural language query string
        context: Optional context (e.g., current assessment being viewed)

    Returns:
        dict with the query result and metadata
    """
    query_lower = query.lower().strip()

    # Pattern matching for common query types
    if any(w in query_lower for w in ["portfolio", "overview", "summary", "stats", "how many"]):
        stats = tool_get_portfolio_stats(db, org_id)
        concentrations = calculate_provider_concentration(db, org_id)
        return {
            "query": query,
            "tool_used": "get_portfolio_stats + provider_concentration",
            "result": {
                "stats": stats,
                "top_concentrations": concentrations[:5],
            },
            "summary": _summarize_portfolio(stats, concentrations),
        }

    if any(w in query_lower for w in ["what if", "outage", "goes down", "simulate", "impact"]):
        # Extract provider name from query
        providers_to_check = [
            "aws", "cloudflare", "azure", "google cloud", "fastly",
            "akamai", "route 53", "cloudfront",
        ]
        target_provider = None
        for p in providers_to_check:
            if p in query_lower:
                target_provider = p
                break

        if target_provider:
            result = tool_simulate_outage(db, org_id, target_provider)
            return {
                "query": query,
                "tool_used": "simulate_outage",
                "result": result,
                "summary": _summarize_simulation(result),
            }

    if any(w in query_lower for w in ["similar", "like", "comparable", "peer"]):
        if context and context.get("assessment_id"):
            similar = tool_find_similar_companies(
                db, org_id, context["assessment_id"]
            )
            return {
                "query": query,
                "tool_used": "find_similar_companies",
                "result": similar,
                "summary": f"Found {len(similar)} companies with similar infrastructure profiles.",
            }

    if any(w in query_lower for w in ["high risk", "worst", "lowest", "vulnerable", "risky"]):
        results = tool_search_assessments(db, org_id, max_score=40, limit=10)
        return {
            "query": query,
            "tool_used": "search_assessments (high risk)",
            "result": results,
            "summary": f"Found {len(results)} high-risk companies (score < 40).",
        }

    if any(w in query_lower for w in ["exposed to", "depend on", "using", "rely on"]):
        providers_to_check = [
            "aws", "cloudflare", "azure", "google", "fastly", "akamai",
        ]
        for p in providers_to_check:
            if p in query_lower:
                results = tool_search_assessments(
                    db, org_id, provider_name=p, limit=20
                )
                return {
                    "query": query,
                    "tool_used": "search_assessments (by provider)",
                    "result": results,
                    "summary": f"Found {len(results)} companies depending on {p}.",
                }

    # If reviewing a specific assessment, provide insights
    if context and context.get("assessment_id"):
        insights = tool_get_risk_insights(db, org_id, context["assessment_id"])
        return {
            "query": query,
            "tool_used": "get_risk_insights",
            "result": insights,
            "summary": f"Generated {len(insights.get('insights', []))} insights for this assessment.",
        }

    # Default: general search
    results = tool_search_assessments(db, org_id, limit=10)
    return {
        "query": query,
        "tool_used": "search_assessments (default)",
        "result": results,
        "summary": f"Showing {len(results)} recent assessments. Try asking about specific providers, risk levels, or outage scenarios.",
    }


def _summarize_portfolio(stats: dict, concentrations: list[dict]) -> str:
    """Generate a human-readable portfolio summary."""
    if stats["total"] == 0:
        return "Your portfolio has no completed assessments yet."

    parts = [
        f"Portfolio has {stats['total']} assessed companies. "
        f"Average resilience score: {stats.get('average_score', 'N/A')}.",
    ]
    if stats.get("high_risk_count", 0) > 0:
        parts.append(
            f"{stats['high_risk_count']} companies ({stats.get('high_risk_percentage', 0)}%) "
            f"are high risk (score < 40)."
        )
    if concentrations:
        top = concentrations[0]
        parts.append(
            f"Highest concentration: {top['provider']} at {top['percentage']}% of portfolio."
        )

    return " ".join(parts)


def _summarize_simulation(result: dict) -> str:
    """Generate a human-readable simulation summary."""
    return (
        f"If {result['provider']} goes down: {result['affected_count']} of "
        f"{result['total_portfolio_size']} insured companies "
        f"({result['affected_percentage']}%) would be affected. "
        f"{result['full_outage_count']} would experience full outage, "
        f"{result['degraded_count']} would be degraded. "
        f"Risk assessment: {result['risk_assessment']}."
    )

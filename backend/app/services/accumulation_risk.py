"""Accumulation / systemic risk engine for portfolio analysis.

Identifies correlated risks across an insurance portfolio — the scenarios
where a single infrastructure failure triggers claims across multiple
insured companies simultaneously.  This is the #1 concern for reinsurers
and is the reason Lloyd's of London estimated a hypothetical cloud outage
could cost insurers $15B+.

Key analyses:
  1. Provider concentration — what % of portfolio depends on a single provider
  2. Single-event maximum loss — worst-case correlated claims
  3. Scenario simulation — "what if AWS us-east-1 goes down for 8 hours?"
  4. Correlation clustering — which insureds share infrastructure
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.models import Assessment


def _get_completed_assessments(db: Session, org_id: str) -> list[Assessment]:
    """Fetch all completed assessments for an organization."""
    return (
        db.query(Assessment)
        .filter(
            Assessment.organization_id == org_id,
            Assessment.status == "completed",
        )
        .all()
    )


def _extract_providers(assessment: Assessment) -> list[dict]:
    """Extract provider dependencies from an assessment's infrastructure data."""
    if not assessment.infrastructure_data:
        return []
    return assessment.infrastructure_data.get("dependencies", [])


def calculate_provider_concentration(db: Session, org_id: str) -> list[dict]:
    """Calculate provider concentration across the portfolio.

    Returns a list of providers sorted by concentration (highest first),
    with counts and risk assessment.
    """
    assessments = _get_completed_assessments(db, org_id)
    if not assessments:
        return []

    total = len(assessments)
    provider_map: dict[str, dict] = {}

    for a in assessments:
        seen_in_this = set()
        for dep in _extract_providers(a):
            name = dep.get("provider_name", "Unknown")
            ptype = dep.get("provider_type", "unknown")
            if name not in seen_in_this:
                seen_in_this.add(name)
                if name not in provider_map:
                    provider_map[name] = {
                        "provider": name,
                        "type": ptype,
                        "count": 0,
                        "companies": [],
                    }
                provider_map[name]["count"] += 1
                provider_map[name]["companies"].append({
                    "domain": a.domain,
                    "company_name": a.company_name,
                    "score": a.resilience_score,
                })

    concentrations = []
    for name, data in provider_map.items():
        pct = round(data["count"] / total * 100, 1)
        risk_level = "critical" if pct > 60 else "high" if pct > 40 else "medium" if pct > 20 else "low"
        concentrations.append({
            "provider": name,
            "type": data["type"],
            "count": data["count"],
            "percentage": pct,
            "risk_level": risk_level,
            "affected_companies": data["companies"],
        })

    return sorted(concentrations, key=lambda x: x["count"], reverse=True)


def simulate_provider_outage(
    db: Session,
    org_id: str,
    provider_name: str,
    outage_duration_hours: float = 4.0,
) -> dict[str, Any]:
    """Simulate the impact of a specific provider going down.

    Identifies all insured companies that depend on the given provider
    and estimates the portfolio exposure.
    """
    assessments = _get_completed_assessments(db, org_id)
    affected = []

    for a in assessments:
        for dep in _extract_providers(a):
            if provider_name.lower() in dep.get("provider_name", "").lower():
                # Determine if it's a sole dependency (SPOF) or one of many
                same_type_deps = [
                    d for d in _extract_providers(a)
                    if d.get("provider_type") == dep.get("provider_type")
                ]
                is_sole = len(same_type_deps) <= 1

                affected.append({
                    "domain": a.domain,
                    "company_name": a.company_name,
                    "resilience_score": a.resilience_score,
                    "dependency_type": dep.get("provider_type"),
                    "is_sole_provider": is_sole,
                    "estimated_impact": "full_outage" if is_sole else "degraded",
                })
                break

    # Estimate severity
    full_outage_count = sum(1 for a in affected if a["is_sole_provider"])
    degraded_count = len(affected) - full_outage_count
    total = len(assessments) if assessments else 1

    return {
        "provider": provider_name,
        "outage_duration_hours": outage_duration_hours,
        "total_portfolio_size": len(assessments),
        "affected_count": len(affected),
        "affected_percentage": round(len(affected) / total * 100, 1),
        "full_outage_count": full_outage_count,
        "degraded_count": degraded_count,
        "affected_companies": affected,
        "risk_assessment": (
            "catastrophic" if len(affected) / total > 0.5
            else "severe" if len(affected) / total > 0.3
            else "significant" if len(affected) / total > 0.1
            else "moderate" if affected
            else "minimal"
        ),
    }


def find_correlated_groups(db: Session, org_id: str) -> list[dict]:
    """Find groups of insured companies that share infrastructure.

    These correlation clusters represent potential correlated-claim events —
    where a single failure triggers multiple claims simultaneously.
    """
    assessments = _get_completed_assessments(db, org_id)
    if not assessments:
        return []

    # Build provider → companies mapping
    provider_companies: dict[str, list[dict]] = {}
    for a in assessments:
        for dep in _extract_providers(a):
            name = dep.get("provider_name", "Unknown")
            if name not in provider_companies:
                provider_companies[name] = []
            provider_companies[name].append({
                "domain": a.domain,
                "company_name": a.company_name,
                "score": a.resilience_score,
            })

    # Find clusters with 3+ companies sharing the same provider
    clusters = []
    for provider, companies in provider_companies.items():
        if len(companies) >= 3:
            avg_score = sum(c["score"] or 0 for c in companies) / len(companies)
            clusters.append({
                "shared_provider": provider,
                "company_count": len(companies),
                "companies": companies,
                "average_score": round(avg_score, 1),
                "correlation_risk": (
                    "critical" if len(companies) >= 10
                    else "high" if len(companies) >= 5
                    else "medium"
                ),
            })

    return sorted(clusters, key=lambda x: x["company_count"], reverse=True)


def get_portfolio_risk_summary(db: Session, org_id: str) -> dict[str, Any]:
    """Generate a comprehensive portfolio risk summary.

    Combines concentration analysis, correlation detection, and
    worst-case scenario estimation.
    """
    concentrations = calculate_provider_concentration(db, org_id)
    clusters = find_correlated_groups(db, org_id)
    assessments = _get_completed_assessments(db, org_id)

    if not assessments:
        return {
            "portfolio_size": 0,
            "systemic_risk_level": "unknown",
            "top_concentrations": [],
            "correlation_clusters": [],
            "worst_case_scenarios": [],
        }

    total = len(assessments)

    # Identify the top 3 worst-case scenarios
    worst_cases = []
    critical_providers = [c for c in concentrations if c["risk_level"] in ("critical", "high")]
    for cp in critical_providers[:3]:
        scenario = simulate_provider_outage(db, org_id, cp["provider"])
        worst_cases.append({
            "scenario": f"{cp['provider']} goes down",
            "affected_percentage": scenario["affected_percentage"],
            "full_outage_count": scenario["full_outage_count"],
            "risk_assessment": scenario["risk_assessment"],
        })

    # Overall systemic risk level
    max_concentration = concentrations[0]["percentage"] if concentrations else 0
    if max_concentration > 60:
        systemic_risk = "critical"
    elif max_concentration > 40:
        systemic_risk = "high"
    elif max_concentration > 25:
        systemic_risk = "elevated"
    else:
        systemic_risk = "manageable"

    return {
        "portfolio_size": total,
        "systemic_risk_level": systemic_risk,
        "top_concentrations": concentrations[:10],
        "correlation_clusters": clusters[:5],
        "worst_case_scenarios": worst_cases,
    }

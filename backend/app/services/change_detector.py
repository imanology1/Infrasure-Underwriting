"""Change detection and monitoring service.

Compares a new assessment against the most recent previous assessment
for the same domain to detect infrastructure changes that may affect
risk. Generates alerts when significant changes are detected.

Key detection capabilities:
  - Provider additions/removals (e.g., dropped secondary DNS)
  - Score changes (improvements or degradations)
  - New SPOF introduction
  - Geographic concentration changes
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models.models import Assessment


def get_previous_assessment(db: Session, domain: str, org_id: str, exclude_id: str | None = None) -> Assessment | None:
    """Fetch the most recent prior assessment for a domain."""
    query = (
        db.query(Assessment)
        .filter(
            Assessment.domain == domain.lower().strip(),
            Assessment.organization_id == org_id,
            Assessment.status == "completed",
        )
        .order_by(desc(Assessment.created_at))
    )
    if exclude_id:
        query = query.filter(Assessment.id != exclude_id)
    return query.first()


def detect_changes(current: Assessment, previous: Assessment) -> dict[str, Any]:
    """Compare two assessments and detect significant changes.

    Returns a dict with:
        - score_change: float (positive = improved, negative = degraded)
        - changes: list of detected change events
        - alerts: list of alert-worthy changes
        - severity: overall severity of changes
    """
    changes: list[dict] = []
    alerts: list[dict] = []

    # --- Score changes ---
    curr_score = current.resilience_score or 0
    prev_score = previous.resilience_score or 0
    score_change = round(curr_score - prev_score, 1)

    if abs(score_change) >= 5:
        direction = "improved" if score_change > 0 else "degraded"
        severity = "low" if abs(score_change) < 15 else "medium" if abs(score_change) < 25 else "high"
        change = {
            "type": "score_change",
            "description": f"Resilience score {direction} by {abs(score_change):.0f} points "
                           f"({prev_score:.0f} → {curr_score:.0f})",
            "severity": severity,
            "previous_value": prev_score,
            "current_value": curr_score,
        }
        changes.append(change)
        if score_change < -10:
            alerts.append({
                "level": "warning" if score_change > -20 else "critical",
                "title": f"Score dropped {abs(score_change):.0f} points for {current.domain}",
                "detail": change["description"],
                "domain": current.domain,
            })

    # --- Sub-score changes ---
    sub_scores = [
        ("dependency_diversity", "Dependency Diversity"),
        ("spof_risk", "SPOF Risk"),
        ("geographic_distribution", "Geographic Distribution"),
        ("historical_outage", "Historical Outage Exposure"),
        ("routing_health", "Routing Health"),
    ]
    for attr, label in sub_scores:
        curr_val = getattr(current, f"{attr}_score", None)
        prev_val = getattr(previous, f"{attr}_score", None)
        if curr_val is not None and prev_val is not None:
            diff = round(curr_val - prev_val, 1)
            if abs(diff) >= 10:
                changes.append({
                    "type": "sub_score_change",
                    "description": f"{label} {'improved' if diff > 0 else 'degraded'} "
                                   f"by {abs(diff):.0f} points ({prev_val:.0f} → {curr_val:.0f})",
                    "severity": "medium" if abs(diff) >= 20 else "low",
                    "category": label,
                    "previous_value": prev_val,
                    "current_value": curr_val,
                })

    # --- Provider changes ---
    curr_deps = {
        d["provider_name"]
        for d in (current.infrastructure_data or {}).get("dependencies", [])
    }
    prev_deps = {
        d["provider_name"]
        for d in (previous.infrastructure_data or {}).get("dependencies", [])
    }

    added_providers = curr_deps - prev_deps
    removed_providers = prev_deps - curr_deps

    for p in added_providers:
        changes.append({
            "type": "provider_added",
            "description": f"New provider detected: {p}",
            "severity": "low",
            "provider": p,
        })

    for p in removed_providers:
        changes.append({
            "type": "provider_removed",
            "description": f"Provider no longer detected: {p}",
            "severity": "medium",
            "provider": p,
        })
        alerts.append({
            "level": "warning",
            "title": f"Provider removed for {current.domain}",
            "detail": f"{p} is no longer in the infrastructure. This may reduce redundancy.",
            "domain": current.domain,
        })

    # --- SPOF changes ---
    curr_spofs = {
        f.get("description", "")
        for f in (current.spof_findings or [])
        if f.get("severity") == "critical"
    }
    prev_spofs = {
        f.get("description", "")
        for f in (previous.spof_findings or [])
        if f.get("severity") == "critical"
    }

    new_spofs = curr_spofs - prev_spofs
    resolved_spofs = prev_spofs - curr_spofs

    for spof in new_spofs:
        changes.append({
            "type": "new_spof",
            "description": f"New critical SPOF: {spof}",
            "severity": "high",
        })
        alerts.append({
            "level": "critical",
            "title": f"New critical SPOF for {current.domain}",
            "detail": spof,
            "domain": current.domain,
        })

    for spof in resolved_spofs:
        changes.append({
            "type": "spof_resolved",
            "description": f"SPOF resolved: {spof}",
            "severity": "low",
        })

    # --- Overall severity ---
    if any(a["level"] == "critical" for a in alerts):
        overall_severity = "critical"
    elif any(a["level"] == "warning" for a in alerts):
        overall_severity = "warning"
    elif changes:
        overall_severity = "info"
    else:
        overall_severity = "none"

    return {
        "domain": current.domain,
        "score_change": score_change,
        "previous_score": prev_score,
        "current_score": curr_score,
        "previous_assessment_date": previous.created_at.isoformat() if previous.created_at else None,
        "current_assessment_date": current.created_at.isoformat() if current.created_at else None,
        "changes": changes,
        "alerts": alerts,
        "overall_severity": overall_severity,
        "providers_added": list(added_providers),
        "providers_removed": list(removed_providers),
    }

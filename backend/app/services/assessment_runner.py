"""Orchestrator that runs a complete risk assessment for a given domain.

Coordinates the DNS scanner and scoring engine, then persists results.
"""

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.models import Assessment
from app.services.dns_scanner import scan_domain
from app.services.scoring_engine import calculate_resilience_score


def run_assessment(assessment: Assessment, db: Session) -> None:
    """Execute the full assessment pipeline for the given Assessment row.

    Steps:
      1. Scan the domain's public infrastructure (DNS, HTTP headers, CNAMEs).
      2. Feed scan results into the scoring engine.
      3. Persist scores and findings back to the Assessment record.
    """
    # Step 1 — Infrastructure scan
    infrastructure = scan_domain(assessment.domain)

    # Step 2 — Scoring
    result = calculate_resilience_score(infrastructure)

    # Step 3 — Persist
    assessment.resilience_score = result["resilience_score"]
    assessment.dependency_diversity_score = result["sub_scores"]["dependency_diversity"]
    assessment.spof_risk_score = result["sub_scores"]["spof_risk"]
    assessment.geographic_distribution_score = result["sub_scores"]["geographic_distribution"]
    assessment.historical_outage_score = result["sub_scores"]["historical_outage"]
    assessment.routing_health_score = result["sub_scores"]["routing_health"]

    assessment.infrastructure_data = {
        "dependencies": infrastructure["dependencies"],
        "ip_geolocations": infrastructure["ip_geolocations"],
        "dns_summary": {
            "a_records": infrastructure["dns_records"]["a"],
            "ns_records": infrastructure["dns_records"]["ns"],
            "mx_records": infrastructure["dns_records"]["mx"],
        },
    }
    assessment.spof_findings = result["spof_findings"]
    assessment.outage_history = [
        f for f in result["all_findings"]
        if f["category"] == "Historical Outage Exposure"
    ]

    assessment.status = "completed"
    assessment.completed_at = datetime.now(timezone.utc)
    db.flush()

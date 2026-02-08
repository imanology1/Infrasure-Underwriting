"""Orchestrator that runs a complete risk assessment for a given domain.

Coordinates all scanners and the scoring engine, then persists results.
V2 integrates the expanded scanner suite: SSL/TLS, security headers,
email security, supply chain analysis, and domain intelligence.
"""

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.models import Assessment
from app.services.dns_scanner import scan_domain
from app.services.domain_intel_scanner import scan_domain_intel
from app.services.email_security_scanner import scan_email_security
from app.services.scoring_engine import calculate_resilience_score
from app.services.security_headers_scanner import scan_security_headers
from app.services.ssl_scanner import scan_ssl
from app.services.supply_chain_scanner import scan_supply_chain

logger = logging.getLogger(__name__)


def run_assessment(assessment: Assessment, db: Session) -> None:
    """Execute the full assessment pipeline for the given Assessment row.

    Steps:
      1. Scan the domain's public infrastructure (DNS, HTTP headers, CNAMEs).
      2. Run extended security scanners (SSL, headers, email, supply chain, domain intel).
      3. Feed all results into the scoring engine.
      4. Persist scores and findings back to the Assessment record.
    """
    domain = assessment.domain

    # Step 1 — Core infrastructure scan
    infrastructure = scan_domain(domain)

    # Step 2 — Extended security scans (each isolated so one failure doesn't block others)
    extended_scans: dict[str, dict] = {}
    _run_scanner(extended_scans, "ssl_tls", scan_ssl, domain)
    _run_scanner(extended_scans, "security_headers", scan_security_headers, domain)
    _run_scanner(extended_scans, "email_security", scan_email_security, domain)
    _run_scanner(extended_scans, "supply_chain", scan_supply_chain, domain)
    _run_scanner(extended_scans, "domain_intel", scan_domain_intel, domain)

    # Step 3 — Scoring
    result = calculate_resilience_score(infrastructure, extended_scans=extended_scans)

    # Step 4 — Persist
    assessment.resilience_score = result["resilience_score"]
    assessment.dependency_diversity_score = result["sub_scores"].get("dependency_diversity")
    assessment.spof_risk_score = result["sub_scores"].get("spof_risk")
    assessment.geographic_distribution_score = result["sub_scores"].get("geographic_distribution")
    assessment.historical_outage_score = result["sub_scores"].get("historical_outage")
    assessment.routing_health_score = result["sub_scores"].get("routing_health")

    assessment.infrastructure_data = {
        "dependencies": infrastructure["dependencies"],
        "ip_geolocations": infrastructure["ip_geolocations"],
        "dns_summary": {
            "a_records": infrastructure["dns_records"]["a"],
            "ns_records": infrastructure["dns_records"]["ns"],
            "mx_records": infrastructure["dns_records"]["mx"],
        },
        "extended_scores": {
            k: {"score": v.get("score")}
            for k, v in extended_scans.items()
        },
        "ssl_tls": _pick(extended_scans.get("ssl_tls", {}),
                         "has_ssl", "certificate", "protocol", "cipher", "deprecated_protocols"),
        "security_headers": _pick(extended_scans.get("security_headers", {}),
                                  "headers_present", "headers_missing"),
        "email_security": _pick(extended_scans.get("email_security", {}),
                                "spf", "dmarc", "dkim", "mx"),
        "supply_chain": _pick(extended_scans.get("supply_chain", {}),
                              "external_scripts_count", "tracker_count",
                              "unique_third_party_hosts", "classifications"),
        "domain_intel": _pick(extended_scans.get("domain_intel", {}),
                              "whois", "domain_age_days", "days_until_expiry",
                              "registrar_lock", "dnssec_enabled"),
    }

    assessment.spof_findings = result["spof_findings"]
    assessment.outage_history = [
        f for f in result["all_findings"]
        if f.get("category") == "Historical Outage Exposure"
    ]

    assessment.status = "completed"
    assessment.completed_at = datetime.now(timezone.utc)
    db.flush()


def _run_scanner(results: dict, key: str, scanner_fn, domain: str) -> None:
    """Run a scanner function, falling back to a neutral result on error."""
    try:
        results[key] = scanner_fn(domain)
    except Exception as exc:
        logger.warning("%s scan failed for %s: %s", key, domain, exc)
        results[key] = {"score": 50.0, "findings": []}


def _pick(data: dict, *keys: str) -> dict:
    """Extract specific keys from a dict, ignoring missing ones."""
    return {k: data[k] for k in keys if k in data}

"""Internet Resilience Scoring Engine.

Implements the weighted, multi-factor scoring algorithm described in the
Risk Scoring Methodology (Section 3 of the product requirements).

Factors and initial weights:
  - Dependency Diversity   30%
  - SPOF Risk              25%
  - Geographic Distribution 20%
  - Historical Outage Impact 15%
  - Routing Health          10%

Each factor yields a sub-score from 0-100.  The final Resilience Score is
the weighted average, with explicit SPOF penalties applied on top.
"""

from __future__ import annotations

import math
from typing import Any

from app.data.outage_catalog import get_outages_for_providers

# ---------------------------------------------------------------------------
# Weights (must sum to 1.0)
# ---------------------------------------------------------------------------

WEIGHTS = {
    "dependency_diversity": 0.30,
    "spof_risk": 0.25,
    "geographic_distribution": 0.20,
    "historical_outage": 0.15,
    "routing_health": 0.10,
}

# Ideal counts used for normalization
IDEAL_UNIQUE_PROVIDERS = 4   # CDN/cloud/DNS combined
IDEAL_UNIQUE_REGIONS = 3
IDEAL_DNS_PROVIDERS = 2


def _clamp(value: float, lo: float = 0.0, hi: float = 100.0) -> float:
    return max(lo, min(hi, value))


# ---------------------------------------------------------------------------
# Sub-score calculators
# ---------------------------------------------------------------------------


def score_dependency_diversity(infrastructure: dict) -> tuple[float, list[dict]]:
    """Score 0-100 based on diversity of CDN, cloud, DNS providers."""
    deps = infrastructure.get("dependencies", [])
    findings: list[dict] = []

    provider_types: dict[str, set[str]] = {
        "cdn": set(),
        "cloud": set(),
        "dns": set(),
        "transit": set(),
    }
    for dep in deps:
        ptype = dep.get("provider_type", "unknown")
        if ptype in provider_types:
            provider_types[ptype].add(dep["provider_name"])

    total_unique = sum(len(v) for v in provider_types.values())
    dns_count = len(provider_types["dns"])
    cdn_count = len(provider_types["cdn"])

    # Base score: ratio of unique providers vs ideal
    base = min(total_unique / IDEAL_UNIQUE_PROVIDERS, 1.0) * 70

    # Bonus for multiple DNS providers
    dns_bonus = min(dns_count / IDEAL_DNS_PROVIDERS, 1.0) * 15

    # Bonus for multiple CDN/cloud providers
    multi_bonus = min(cdn_count, 2) / 2 * 15

    score = _clamp(base + dns_bonus + multi_bonus)

    if dns_count <= 1:
        findings.append({
            "category": "Dependency Diversity",
            "description": f"Only {dns_count} DNS provider(s) detected. Consider adding a secondary DNS provider.",
            "severity": "medium",
            "affected_provider": list(provider_types["dns"])[0] if provider_types["dns"] else None,
        })

    if cdn_count == 0:
        findings.append({
            "category": "Dependency Diversity",
            "description": "No CDN detected. Using a CDN improves resilience and performance.",
            "severity": "low",
            "affected_provider": None,
        })

    return round(score, 1), findings


def score_spof_risk(infrastructure: dict) -> tuple[float, list[dict]]:
    """Score 0-100 based on single-point-of-failure analysis.

    Starts at 100 and penalizes for each SPOF detected.
    """
    deps = infrastructure.get("dependencies", [])
    findings: list[dict] = []
    score = 100.0

    types: dict[str, list[str]] = {}
    for dep in deps:
        ptype = dep.get("provider_type", "unknown")
        types.setdefault(ptype, []).append(dep["provider_name"])

    # Single DNS provider → big penalty
    if len(types.get("dns", [])) <= 1:
        score -= 30
        provider = types.get("dns", ["Unknown"])[0]
        findings.append({
            "category": "Single Point of Failure",
            "description": f"All DNS resolution depends on {provider}. If it goes down, the entire domain becomes unreachable.",
            "severity": "critical",
            "affected_provider": provider,
        })

    # Single CDN / cloud → moderate penalty
    cdn_cloud = set(types.get("cdn", []) + types.get("cloud", []))
    if len(cdn_cloud) == 1:
        provider = list(cdn_cloud)[0]
        score -= 20
        findings.append({
            "category": "Single Point of Failure",
            "description": f"All web traffic flows through {provider}. An outage there means full downtime.",
            "severity": "high",
            "affected_provider": provider,
        })
    elif len(cdn_cloud) == 0:
        score -= 10
        findings.append({
            "category": "Single Point of Failure",
            "description": "No CDN or cloud provider detected; likely self-hosted with limited redundancy.",
            "severity": "medium",
            "affected_provider": None,
        })

    # Check geographic concentration
    geos = infrastructure.get("ip_geolocations", [])
    regions = {g.get("region") for g in geos if g.get("region") != "unknown"}
    if len(regions) <= 1 and len(geos) > 0:
        score -= 15
        findings.append({
            "category": "Single Point of Failure",
            "description": f"All resolved IPs appear to be in a single region ({regions.pop() if regions else 'unknown'}). Regional failure would cause total outage.",
            "severity": "high",
            "affected_provider": None,
        })

    return _clamp(round(score, 1)), findings


def score_geographic_distribution(infrastructure: dict) -> tuple[float, list[dict]]:
    """Score 0-100 based on how geographically distributed the infrastructure is."""
    findings: list[dict] = []
    geos = infrastructure.get("ip_geolocations", [])

    if not geos:
        return 50.0, [{
            "category": "Geographic Distribution",
            "description": "Could not determine geographic distribution — no IPs resolved.",
            "severity": "low",
            "affected_provider": None,
        }]

    regions = {g.get("region") for g in geos if g.get("region") != "unknown"}
    known_regions = len(regions)

    # Score based on number of distinct regions
    if known_regions >= 3:
        score = 100.0
    elif known_regions == 2:
        score = 70.0
        findings.append({
            "category": "Geographic Distribution",
            "description": f"Infrastructure spans 2 regions ({', '.join(regions)}). Consider adding a third for greater resilience.",
            "severity": "low",
            "affected_provider": None,
        })
    elif known_regions == 1:
        score = 35.0
        findings.append({
            "category": "Geographic Distribution",
            "description": f"All infrastructure concentrated in {list(regions)[0]}. A regional disaster would cause total outage.",
            "severity": "high",
            "affected_provider": None,
        })
    else:
        score = 50.0  # unknown regions — neutral

    return round(score, 1), findings


def score_historical_outage(infrastructure: dict) -> tuple[float, list[dict]]:
    """Score 0-100 based on historical outage exposure.

    Cross-references detected providers with the outage catalog.
    """
    findings: list[dict] = []
    deps = infrastructure.get("dependencies", [])
    provider_names = [d["provider_name"] for d in deps]

    outages = get_outages_for_providers(provider_names)

    if not outages:
        return 95.0, [{
            "category": "Historical Outage Exposure",
            "description": "No major historical outages found for detected providers.",
            "severity": "low",
            "affected_provider": None,
        }]

    # Penalty per outage — weighted by severity
    severity_penalty = {"minor": 3, "moderate": 7, "major": 15, "catastrophic": 25}
    total_penalty = sum(
        severity_penalty.get(o.get("severity", "moderate"), 7) for o in outages
    )

    score = _clamp(100 - total_penalty)

    # Cap findings at 5 most severe
    sorted_outages = sorted(
        outages,
        key=lambda o: list(severity_penalty.keys()).index(o.get("severity", "moderate")),
        reverse=True,
    )
    for o in sorted_outages[:5]:
        findings.append({
            "category": "Historical Outage Exposure",
            "description": f"{o['title']} — {o.get('description', '')}",
            "severity": o.get("severity", "moderate"),
            "affected_provider": o.get("provider"),
        })

    return round(score, 1), findings


def score_routing_health(infrastructure: dict) -> tuple[float, list[dict]]:
    """Score 0-100 based on routing / BGP health indicators.

    For MVP this uses heuristics.  Full implementation would query RPKI
    validators and BGP monitoring feeds.
    """
    findings: list[dict] = []
    dns = infrastructure.get("dns_records", {})

    # Heuristic: presence of CAA and/or DMARC TXT records as a proxy for
    # routing/security maturity.
    txt_records = dns.get("txt", [])
    has_spf = any("v=spf1" in t for t in txt_records)
    has_dmarc = any("v=dmarc" in t.lower() for t in txt_records)

    score = 60.0  # baseline
    if has_spf:
        score += 15
    else:
        findings.append({
            "category": "Routing Health",
            "description": "No SPF record detected — email infrastructure may be spoofable.",
            "severity": "low",
            "affected_provider": None,
        })
    if has_dmarc:
        score += 15
    else:
        findings.append({
            "category": "Routing Health",
            "description": "No DMARC record detected — email authentication not enforced.",
            "severity": "low",
            "affected_provider": None,
        })

    # Bonus for DNSSEC (check if RRSIG records exist — simplified)
    score += 10  # assume DNSSEC check placeholder

    return _clamp(round(score, 1)), findings


# ---------------------------------------------------------------------------
# Composite score calculator
# ---------------------------------------------------------------------------


def calculate_resilience_score(infrastructure: dict) -> dict[str, Any]:
    """Run the full scoring pipeline and return scores + findings.

    Returns a dict with:
      - resilience_score: float (0-100)
      - sub_scores: dict of individual category scores
      - spof_findings: list of SPOF-specific findings
      - all_findings: combined list of all findings
    """
    dd_score, dd_findings = score_dependency_diversity(infrastructure)
    spof_score, spof_findings = score_spof_risk(infrastructure)
    geo_score, geo_findings = score_geographic_distribution(infrastructure)
    hist_score, hist_findings = score_historical_outage(infrastructure)
    rh_score, rh_findings = score_routing_health(infrastructure)

    # Weighted composite
    composite = (
        WEIGHTS["dependency_diversity"] * dd_score
        + WEIGHTS["spof_risk"] * spof_score
        + WEIGHTS["geographic_distribution"] * geo_score
        + WEIGHTS["historical_outage"] * hist_score
        + WEIGHTS["routing_health"] * rh_score
    )

    # Apply extra penalty if any critical SPOF is found
    critical_spofs = [f for f in spof_findings if f["severity"] == "critical"]
    if critical_spofs:
        composite *= 0.85  # 15% penalty multiplier

    resilience_score = _clamp(round(composite, 1))

    all_findings = dd_findings + spof_findings + geo_findings + hist_findings + rh_findings

    return {
        "resilience_score": resilience_score,
        "sub_scores": {
            "dependency_diversity": dd_score,
            "spof_risk": spof_score,
            "geographic_distribution": geo_score,
            "historical_outage": hist_score,
            "routing_health": rh_score,
        },
        "spof_findings": spof_findings,
        "all_findings": all_findings,
    }

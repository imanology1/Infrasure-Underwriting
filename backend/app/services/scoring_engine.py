"""Internet Resilience Scoring Engine — v2.

Implements the weighted, multi-factor scoring algorithm. V2 adds four new
factors from the expanded scanner suite and makes weights configurable.

Factors and default weights (must sum to 1.0):
  - Dependency Diversity      15%
  - SPOF Risk                 15%
  - Geographic Distribution   10%
  - Historical Outage Impact  10%
  - Routing Health             5%
  - SSL/TLS Security          15%   (NEW)
  - Security Headers          10%   (NEW)
  - Email Security            10%   (NEW)
  - Supply Chain Risk          5%   (NEW)
  - Domain Intelligence        5%   (NEW)

Each factor yields a sub-score from 0-100.  The final Resilience Score is
the weighted average, with explicit SPOF penalties applied on top.
"""

from __future__ import annotations

from typing import Any

from app.data.outage_catalog import get_outages_for_providers

# ---------------------------------------------------------------------------
# Default weights (must sum to 1.0).  Can be overridden per-organization.
# ---------------------------------------------------------------------------

DEFAULT_WEIGHTS: dict[str, float] = {
    "dependency_diversity": 0.15,
    "spof_risk": 0.15,
    "geographic_distribution": 0.10,
    "historical_outage": 0.10,
    "routing_health": 0.05,
    "ssl_tls": 0.15,
    "security_headers": 0.10,
    "email_security": 0.10,
    "supply_chain": 0.05,
    "domain_intel": 0.05,
}

# Legacy weights for backward compatibility with tests that don't supply
# the new scanner results.
LEGACY_WEIGHTS: dict[str, float] = {
    "dependency_diversity": 0.30,
    "spof_risk": 0.25,
    "geographic_distribution": 0.20,
    "historical_outage": 0.15,
    "routing_health": 0.10,
}

# Ideal counts used for normalization
IDEAL_UNIQUE_PROVIDERS = 4
IDEAL_UNIQUE_REGIONS = 3
IDEAL_DNS_PROVIDERS = 2


def _clamp(value: float, lo: float = 0.0, hi: float = 100.0) -> float:
    return max(lo, min(hi, value))


# ---------------------------------------------------------------------------
# Original sub-score calculators (infrastructure scan)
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

    base = min(total_unique / IDEAL_UNIQUE_PROVIDERS, 1.0) * 70
    dns_bonus = min(dns_count / IDEAL_DNS_PROVIDERS, 1.0) * 15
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
    """Score 0-100 based on single-point-of-failure analysis."""
    deps = infrastructure.get("dependencies", [])
    findings: list[dict] = []
    score = 100.0

    types: dict[str, list[str]] = {}
    for dep in deps:
        ptype = dep.get("provider_type", "unknown")
        types.setdefault(ptype, []).append(dep["provider_name"])

    if len(types.get("dns", [])) <= 1:
        score -= 30
        provider = types.get("dns", ["Unknown"])[0]
        findings.append({
            "category": "Single Point of Failure",
            "description": f"All DNS resolution depends on {provider}. If it goes down, the entire domain becomes unreachable.",
            "severity": "critical",
            "affected_provider": provider,
        })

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
        score = 50.0

    return round(score, 1), findings


def score_historical_outage(infrastructure: dict) -> tuple[float, list[dict]]:
    """Score 0-100 based on historical outage exposure."""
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

    severity_penalty = {"minor": 3, "moderate": 7, "major": 15, "catastrophic": 25}
    total_penalty = sum(
        severity_penalty.get(o.get("severity", "moderate"), 7) for o in outages
    )

    score = _clamp(100 - total_penalty)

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
    """Score 0-100 based on routing / BGP health indicators."""
    findings: list[dict] = []
    dns = infrastructure.get("dns_records", {})

    txt_records = dns.get("txt", [])
    has_spf = any("v=spf1" in t for t in txt_records)
    has_dmarc = any("v=dmarc" in t.lower() for t in txt_records)

    score = 60.0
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

    # DNSSEC: use domain_intel results if available, otherwise neutral
    domain_intel = infrastructure.get("domain_intel", {})
    if domain_intel.get("dnssec_enabled"):
        score += 10
    elif domain_intel:
        # domain_intel was run but DNSSEC is off
        findings.append({
            "category": "Routing Health",
            "description": "DNSSEC is not enabled — DNS responses can be spoofed.",
            "severity": "medium",
            "affected_provider": None,
        })
    else:
        # No domain_intel data — give partial credit (unknown)
        score += 5

    return _clamp(round(score, 1)), findings


# ---------------------------------------------------------------------------
# Composite score calculator
# ---------------------------------------------------------------------------


def calculate_resilience_score(
    infrastructure: dict,
    extended_scans: dict[str, dict] | None = None,
    custom_weights: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Run the full scoring pipeline and return scores + findings.

    Args:
        infrastructure: Core DNS/CDN/cloud scan results.
        extended_scans: Optional dict with keys matching scanner names
                        (ssl_tls, security_headers, email_security,
                        supply_chain, domain_intel). Each value should
                        have a "score" key (0-100) and "findings" list.
        custom_weights: Optional weight overrides per organization.

    Returns a dict with:
      - resilience_score: float (0-100)
      - sub_scores: dict of individual category scores
      - spof_findings: list of SPOF-specific findings
      - all_findings: combined list of all findings
    """
    extended_scans = extended_scans or {}

    # Inject domain_intel into infrastructure for routing_health to use
    if "domain_intel" in extended_scans:
        infrastructure = {**infrastructure, "domain_intel": extended_scans["domain_intel"]}

    # Calculate core sub-scores
    dd_score, dd_findings = score_dependency_diversity(infrastructure)
    spof_score, spof_findings = score_spof_risk(infrastructure)
    geo_score, geo_findings = score_geographic_distribution(infrastructure)
    hist_score, hist_findings = score_historical_outage(infrastructure)
    rh_score, rh_findings = score_routing_health(infrastructure)

    sub_scores: dict[str, float] = {
        "dependency_diversity": dd_score,
        "spof_risk": spof_score,
        "geographic_distribution": geo_score,
        "historical_outage": hist_score,
        "routing_health": rh_score,
    }

    all_findings = dd_findings + spof_findings + geo_findings + hist_findings + rh_findings

    # Add extended scanner scores
    for scanner_key in ("ssl_tls", "security_headers", "email_security", "supply_chain", "domain_intel"):
        scan_result = extended_scans.get(scanner_key)
        if scan_result:
            sub_scores[scanner_key] = scan_result.get("score", 50.0)
            all_findings.extend(scan_result.get("findings", []))

    # Determine which weights to use
    has_extended = any(k in extended_scans for k in DEFAULT_WEIGHTS if k not in LEGACY_WEIGHTS)
    if custom_weights:
        weights = custom_weights
    elif has_extended:
        weights = DEFAULT_WEIGHTS
    else:
        weights = LEGACY_WEIGHTS

    # Weighted composite — only include factors that have scores
    composite = 0.0
    total_weight = 0.0
    for factor, weight in weights.items():
        if factor in sub_scores:
            composite += weight * sub_scores[factor]
            total_weight += weight

    # Normalize if not all factors are present
    if total_weight > 0 and total_weight < 1.0:
        composite = composite / total_weight

    # Apply extra penalty if any critical SPOF is found
    critical_spofs = [f for f in spof_findings if f["severity"] == "critical"]
    if critical_spofs:
        composite *= 0.85

    resilience_score = _clamp(round(composite, 1))

    return {
        "resilience_score": resilience_score,
        "sub_scores": sub_scores,
        "spof_findings": spof_findings,
        "all_findings": all_findings,
    }

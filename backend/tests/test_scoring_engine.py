"""Tests for the Internet Resilience Scoring Engine."""

import pytest

from app.services.scoring_engine import (
    calculate_resilience_score,
    score_dependency_diversity,
    score_geographic_distribution,
    score_historical_outage,
    score_routing_health,
    score_spof_risk,
)


def _make_infra(
    deps=None,
    geos=None,
    dns=None,
):
    """Helper to build a minimal infrastructure dict for testing."""
    return {
        "dependencies": deps or [],
        "ip_geolocations": geos or [],
        "dns_records": dns or {"a": [], "aaaa": [], "ns": [], "mx": [], "cname": [], "txt": []},
    }


# ---------------------------------------------------------------------------
# Dependency Diversity
# ---------------------------------------------------------------------------

class TestDependencyDiversity:
    def test_no_providers_yields_low_score(self):
        score, _ = score_dependency_diversity(_make_infra())
        assert score < 30

    def test_multiple_providers_yields_high_score(self):
        deps = [
            {"provider_name": "Cloudflare", "provider_type": "cdn"},
            {"provider_name": "AWS", "provider_type": "cloud"},
            {"provider_name": "Route 53", "provider_type": "dns"},
            {"provider_name": "Google Cloud DNS", "provider_type": "dns"},
        ]
        score, findings = score_dependency_diversity(_make_infra(deps=deps))
        assert score >= 70
        # Should not flag single DNS since we have 2
        dns_findings = [f for f in findings if "DNS" in f["description"]]
        assert len(dns_findings) == 0

    def test_single_dns_generates_finding(self):
        deps = [{"provider_name": "Cloudflare", "provider_type": "dns"}]
        _, findings = score_dependency_diversity(_make_infra(deps=deps))
        assert any("DNS" in f["description"] for f in findings)


# ---------------------------------------------------------------------------
# SPOF Risk
# ---------------------------------------------------------------------------

class TestSPOFRisk:
    def test_no_deps_has_spof_penalties(self):
        score, findings = score_spof_risk(_make_infra())
        assert score < 80
        assert len(findings) > 0

    def test_single_dns_is_critical_spof(self):
        deps = [{"provider_name": "Route 53", "provider_type": "dns"}]
        score, findings = score_spof_risk(_make_infra(deps=deps))
        critical = [f for f in findings if f["severity"] == "critical"]
        assert len(critical) >= 1
        assert score < 75

    def test_diverse_infra_yields_high_score(self):
        deps = [
            {"provider_name": "Route 53", "provider_type": "dns"},
            {"provider_name": "Cloudflare DNS", "provider_type": "dns"},
            {"provider_name": "Cloudflare", "provider_type": "cdn"},
            {"provider_name": "Fastly", "provider_type": "cdn"},
        ]
        geos = [
            {"ip": "1.2.3.4", "hostname": "us-east", "region": "US East"},
            {"ip": "5.6.7.8", "hostname": "eu-west", "region": "Europe"},
        ]
        score, findings = score_spof_risk(_make_infra(deps=deps, geos=geos))
        assert score >= 80


# ---------------------------------------------------------------------------
# Geographic Distribution
# ---------------------------------------------------------------------------

class TestGeographicDistribution:
    def test_no_geolocations_returns_neutral(self):
        score, _ = score_geographic_distribution(_make_infra())
        assert score == 50.0

    def test_single_region_penalized(self):
        geos = [
            {"ip": "1.2.3.4", "hostname": "h1", "region": "US East"},
            {"ip": "5.6.7.8", "hostname": "h2", "region": "US East"},
        ]
        score, findings = score_geographic_distribution(_make_infra(geos=geos))
        assert score < 50
        assert any(f["severity"] == "high" for f in findings)

    def test_three_regions_is_perfect(self):
        geos = [
            {"ip": "1.1.1.1", "hostname": "h", "region": "US East"},
            {"ip": "2.2.2.2", "hostname": "h", "region": "Europe"},
            {"ip": "3.3.3.3", "hostname": "h", "region": "Asia Pacific"},
        ]
        score, _ = score_geographic_distribution(_make_infra(geos=geos))
        assert score == 100.0


# ---------------------------------------------------------------------------
# Historical Outage
# ---------------------------------------------------------------------------

class TestHistoricalOutage:
    def test_no_matching_outages_gives_high_score(self):
        deps = [{"provider_name": "SomeObscureProvider", "provider_type": "cdn"}]
        score, _ = score_historical_outage(_make_infra(deps=deps))
        assert score >= 90

    def test_aws_dependency_reduces_score(self):
        deps = [{"provider_name": "AWS", "provider_type": "cloud"}]
        score, findings = score_historical_outage(_make_infra(deps=deps))
        assert score < 95
        assert len(findings) > 0


# ---------------------------------------------------------------------------
# Routing Health
# ---------------------------------------------------------------------------

class TestRoutingHealth:
    def test_baseline_without_records(self):
        score, findings = score_routing_health(_make_infra())
        assert 60 <= score <= 80
        assert any("SPF" in f["description"] for f in findings)

    def test_spf_and_dmarc_boost_score(self):
        dns = {
            "a": [], "aaaa": [], "ns": [], "mx": [], "cname": [],
            "txt": ["v=spf1 include:_spf.google.com ~all", "v=DMARC1; p=reject"],
        }
        score, _ = score_routing_health(_make_infra(dns=dns))
        assert score >= 90


# ---------------------------------------------------------------------------
# Full composite score
# ---------------------------------------------------------------------------

class TestCompositeScore:
    def test_well_diversified_company_gets_high_score(self):
        infra = _make_infra(
            deps=[
                {"provider_name": "Cloudflare", "provider_type": "cdn"},
                {"provider_name": "Fastly", "provider_type": "cdn"},
                {"provider_name": "Route 53", "provider_type": "dns"},
                {"provider_name": "Google Cloud DNS", "provider_type": "dns"},
                {"provider_name": "AWS", "provider_type": "cloud"},
            ],
            geos=[
                {"ip": "1.1.1.1", "hostname": "h", "region": "US East"},
                {"ip": "2.2.2.2", "hostname": "h", "region": "Europe"},
                {"ip": "3.3.3.3", "hostname": "h", "region": "Asia Pacific"},
            ],
            dns={
                "a": ["1.1.1.1"], "aaaa": [], "ns": ["ns1.example.com"], "mx": [],
                "cname": [],
                "txt": ["v=spf1 include:_spf.google.com ~all", "v=DMARC1; p=reject"],
            },
        )
        result = calculate_resilience_score(infra)
        assert result["resilience_score"] >= 60
        assert "sub_scores" in result
        assert len(result["all_findings"]) > 0

    def test_single_provider_company_gets_low_score(self):
        infra = _make_infra(
            deps=[{"provider_name": "Cloudflare", "provider_type": "dns"}],
            geos=[{"ip": "1.1.1.1", "hostname": "h", "region": "US East"}],
        )
        result = calculate_resilience_score(infra)
        assert result["resilience_score"] < 50

    def test_empty_infra_still_returns_valid_result(self):
        result = calculate_resilience_score(_make_infra())
        assert 0 <= result["resilience_score"] <= 100
        assert "sub_scores" in result
        assert "spof_findings" in result

"""Tests for the change detection service."""

import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock

from app.services.change_detector import detect_changes


def _make_assessment(**kwargs):
    """Create a mock Assessment object."""
    a = MagicMock()
    a.id = kwargs.get("id", uuid.uuid4())
    a.domain = kwargs.get("domain", "example.com")
    a.resilience_score = kwargs.get("score", 50.0)
    a.dependency_diversity_score = kwargs.get("dd_score", 50.0)
    a.spof_risk_score = kwargs.get("spof_score", 50.0)
    a.geographic_distribution_score = kwargs.get("geo_score", 50.0)
    a.historical_outage_score = kwargs.get("hist_score", 50.0)
    a.routing_health_score = kwargs.get("rh_score", 50.0)
    a.infrastructure_data = kwargs.get("infra", {"dependencies": []})
    a.spof_findings = kwargs.get("spof_findings", [])
    a.created_at = kwargs.get("created_at", datetime.now(timezone.utc))
    return a


class TestChangeDetection:
    def test_no_changes_returns_empty(self):
        old = _make_assessment(score=60)
        new = _make_assessment(score=60)
        result = detect_changes(new, old)
        assert result["score_change"] == 0
        assert result["overall_severity"] == "none"
        assert len(result["changes"]) == 0

    def test_score_improvement_detected(self):
        old = _make_assessment(score=40)
        new = _make_assessment(score=65)
        result = detect_changes(new, old)
        assert result["score_change"] == 25.0
        assert any(c["type"] == "score_change" for c in result["changes"])
        assert "improved" in result["changes"][0]["description"]

    def test_score_degradation_triggers_alert(self):
        old = _make_assessment(score=70)
        new = _make_assessment(score=45)
        result = detect_changes(new, old)
        assert result["score_change"] == -25.0
        assert len(result["alerts"]) > 0
        assert result["overall_severity"] in ("warning", "critical")

    def test_provider_removal_detected(self):
        old = _make_assessment(infra={
            "dependencies": [
                {"provider_name": "Cloudflare", "provider_type": "cdn"},
                {"provider_name": "Fastly", "provider_type": "cdn"},
            ]
        })
        new = _make_assessment(infra={
            "dependencies": [
                {"provider_name": "Cloudflare", "provider_type": "cdn"},
            ]
        })
        result = detect_changes(new, old)
        assert "Fastly" in result["providers_removed"]
        assert any(c["type"] == "provider_removed" for c in result["changes"])

    def test_provider_addition_detected(self):
        old = _make_assessment(infra={
            "dependencies": [{"provider_name": "AWS", "provider_type": "cloud"}]
        })
        new = _make_assessment(infra={
            "dependencies": [
                {"provider_name": "AWS", "provider_type": "cloud"},
                {"provider_name": "Azure", "provider_type": "cloud"},
            ]
        })
        result = detect_changes(new, old)
        assert "Azure" in result["providers_added"]

    def test_new_critical_spof_triggers_alert(self):
        old = _make_assessment(spof_findings=[])
        new = _make_assessment(spof_findings=[{
            "description": "All DNS depends on single provider",
            "severity": "critical",
        }])
        result = detect_changes(new, old)
        assert any(c["type"] == "new_spof" for c in result["changes"])
        assert any(a["level"] == "critical" for a in result["alerts"])
        assert result["overall_severity"] == "critical"

    def test_resolved_spof_detected(self):
        old = _make_assessment(spof_findings=[{
            "description": "Single DNS provider",
            "severity": "critical",
        }])
        new = _make_assessment(spof_findings=[])
        result = detect_changes(new, old)
        assert any(c["type"] == "spof_resolved" for c in result["changes"])

    def test_sub_score_change_detected(self):
        old = _make_assessment(dd_score=80)
        new = _make_assessment(dd_score=50)
        result = detect_changes(new, old)
        assert any(
            c["type"] == "sub_score_change" and "Dependency" in c.get("category", "")
            for c in result["changes"]
        )

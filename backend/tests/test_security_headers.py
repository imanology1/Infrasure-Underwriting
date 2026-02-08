"""Tests for the security headers scanner."""

from unittest.mock import patch

from app.services.security_headers_scanner import (
    _evaluate_csp,
    _evaluate_hsts,
    scan_security_headers,
)


class TestHSTSEvaluation:
    def test_short_max_age_flagged(self):
        findings = _evaluate_hsts("max-age=3600")
        assert any("max-age" in f["description"] for f in findings)

    def test_good_hsts_no_critical_findings(self):
        findings = _evaluate_hsts("max-age=31536000; includeSubDomains; preload")
        # Should have no findings for a fully configured HSTS
        assert len(findings) == 0

    def test_missing_include_subdomains(self):
        findings = _evaluate_hsts("max-age=31536000; preload")
        assert any("includeSubDomains" in f["description"] for f in findings)

    def test_missing_preload(self):
        findings = _evaluate_hsts("max-age=31536000; includeSubDomains")
        assert any("preload" in f["description"] for f in findings)


class TestCSPEvaluation:
    def test_unsafe_inline_flagged(self):
        findings = _evaluate_csp("default-src 'self' 'unsafe-inline'")
        assert any("unsafe-inline" in f["description"] for f in findings)

    def test_unsafe_eval_flagged(self):
        findings = _evaluate_csp("default-src 'self' 'unsafe-eval'")
        assert any("unsafe-eval" in f["description"] for f in findings)

    def test_missing_default_src_flagged(self):
        findings = _evaluate_csp("img-src 'self'")
        assert any("default-src" in f["description"] for f in findings)

    def test_good_csp_no_findings(self):
        findings = _evaluate_csp("default-src 'self'; script-src 'self'")
        assert len(findings) == 0


class TestSecurityHeadersScan:
    @patch("app.services.security_headers_scanner._fetch_headers", return_value=None)
    def test_unreachable_domain(self, _mock):
        result = scan_security_headers("unreachable.example")
        assert result["score"] == 0.0
        assert len(result["findings"]) > 0

    @patch("app.services.security_headers_scanner._fetch_headers")
    def test_all_headers_present_high_score(self, mock_fetch):
        mock_fetch.return_value = {
            "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
            "content-security-policy": "default-src 'self'; script-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=(), microphone=()",
            "x-xss-protection": "1; mode=block",
        }
        result = scan_security_headers("secure.example.com")
        assert result["score"] >= 70
        assert len(result["headers_missing"]) == 0

    @patch("app.services.security_headers_scanner._fetch_headers")
    def test_no_headers_low_score(self, mock_fetch):
        mock_fetch.return_value = {"content-type": "text/html"}
        result = scan_security_headers("insecure.example.com")
        assert result["score"] < 20
        assert len(result["headers_missing"]) >= 5

    @patch("app.services.security_headers_scanner._fetch_headers")
    def test_server_version_leakage_flagged(self, mock_fetch):
        mock_fetch.return_value = {
            "server": "Apache/2.4.49",
            "content-type": "text/html",
        }
        result = scan_security_headers("leaky.example.com")
        assert any("version" in f["description"].lower() for f in result["findings"])

"""Tests for the email security scanner."""

from unittest.mock import patch

from app.services.email_security_scanner import (
    _parse_dmarc,
    _parse_spf,
    scan_email_security,
)


class TestSPFParsing:
    @patch("app.services.email_security_scanner._query_txt", return_value=[])
    def test_no_spf_record(self, _mock):
        result = _parse_spf("example.com")
        assert result["exists"] is False
        assert result["strictness"] == "none"
        assert len(result["issues"]) > 0

    @patch("app.services.email_security_scanner._query_txt",
           return_value=["v=spf1 include:_spf.google.com -all"])
    def test_hard_fail_spf(self, _mock):
        result = _parse_spf("example.com")
        assert result["exists"] is True
        assert result["strictness"] == "hard_fail"
        assert result["include_count"] == 1

    @patch("app.services.email_security_scanner._query_txt",
           return_value=["v=spf1 include:spf.protection.outlook.com ~all"])
    def test_soft_fail_spf(self, _mock):
        result = _parse_spf("example.com")
        assert result["strictness"] == "soft_fail"
        assert any("~all" in issue for issue in result["issues"])

    @patch("app.services.email_security_scanner._query_txt",
           return_value=["v=spf1 +all"])
    def test_pass_all_is_dangerous(self, _mock):
        result = _parse_spf("example.com")
        assert result["strictness"] == "pass_all"
        assert any("CRITICAL" in issue for issue in result["issues"])

    @patch("app.services.email_security_scanner._query_txt",
           return_value=["v=spf1 ?all"])
    def test_neutral_spf(self, _mock):
        result = _parse_spf("example.com")
        assert result["strictness"] == "neutral"

    @patch("app.services.email_security_scanner._query_txt",
           return_value=[
               "v=spf1 include:a include:b include:c include:d include:e "
               "include:f include:g include:h include:i -all"
           ])
    def test_excessive_includes_warning(self, _mock):
        result = _parse_spf("example.com")
        assert result["include_count"] == 9
        assert any("lookup limit" in issue for issue in result["issues"])


class TestDMARCParsing:
    @patch("app.services.email_security_scanner._query_txt", return_value=[])
    def test_no_dmarc_record(self, _mock):
        result = _parse_dmarc("example.com")
        assert result["exists"] is False
        assert result["policy"] == "none"

    @patch("app.services.email_security_scanner._query_txt",
           return_value=["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"])
    def test_reject_policy(self, _mock):
        result = _parse_dmarc("example.com")
        assert result["exists"] is True
        assert result["policy"] == "reject"
        assert result["reporting"] is True

    @patch("app.services.email_security_scanner._query_txt",
           return_value=["v=DMARC1; p=none"])
    def test_none_policy_flagged(self, _mock):
        result = _parse_dmarc("example.com")
        assert result["policy"] == "none"
        assert any("no enforcement" in issue.lower() for issue in result["issues"])

    @patch("app.services.email_security_scanner._query_txt",
           return_value=["v=DMARC1; p=quarantine; pct=50"])
    def test_partial_percentage_flagged(self, _mock):
        result = _parse_dmarc("example.com")
        assert result["policy"] == "quarantine"
        assert any("50%" in issue for issue in result["issues"])


class TestEmailSecurityScore:
    @patch("app.services.email_security_scanner._query_txt", return_value=[])
    @patch("app.services.email_security_scanner._query_mx", return_value=[])
    def test_no_email_config_low_score(self, _mx, _txt):
        result = scan_email_security("example.com")
        assert result["score"] < 20

    @patch("app.services.email_security_scanner._query_txt")
    @patch("app.services.email_security_scanner._query_mx",
           return_value=["10 mail.example.com", "20 mail2.example.com"])
    def test_full_email_security_high_score(self, _mx, mock_txt):
        # Return different values based on the domain queried
        def txt_side_effect(domain):
            if domain == "example.com":
                return ["v=spf1 include:_spf.google.com -all"]
            elif domain == "_dmarc.example.com":
                return ["v=DMARC1; p=reject; rua=mailto:d@example.com"]
            elif "_domainkey" in domain:
                if "google" in domain:
                    return ["v=DKIM1; k=rsa; p=MIG..."]
                return []
            return []

        mock_txt.side_effect = txt_side_effect
        result = scan_email_security("example.com")
        assert result["score"] >= 80
        assert result["spf"]["strictness"] == "hard_fail"
        assert result["dmarc"]["policy"] == "reject"

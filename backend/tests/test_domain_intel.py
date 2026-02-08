"""Tests for the domain intelligence scanner."""

from app.services.domain_intel_scanner import _parse_date, _parse_whois


class TestWHOISParsing:
    def test_parses_standard_whois(self):
        raw = """
Domain Name: EXAMPLE.COM
Registrar: Example Registrar, Inc.
Creation Date: 2010-01-15T00:00:00Z
Registry Expiry Date: 2030-01-15T00:00:00Z
Updated Date: 2024-06-01T00:00:00Z
Domain Status: clientTransferProhibited
Domain Status: clientDeleteProhibited
Name Server: ns1.example.com
Name Server: ns2.example.com
DNSSEC: signedDelegation
"""
        result = _parse_whois(raw)
        assert result["registrar"] == "Example Registrar, Inc."
        assert result["creation_date"] == "2010-01-15T00:00:00Z"
        assert result["expiration_date"] == "2030-01-15T00:00:00Z"
        assert "clientTransferProhibited" in result["status"]
        assert "clientDeleteProhibited" in result["status"]
        assert len(result["name_servers"]) == 2
        assert "signedDelegation" in result["dnssec"]

    def test_handles_empty_whois(self):
        result = _parse_whois("")
        assert result["registrar"] is None
        assert result["creation_date"] is None
        assert len(result["status"]) == 0

    def test_deduplicates_status(self):
        raw = """
Domain Status: clientTransferProhibited
Domain Status: clientTransferProhibited
"""
        result = _parse_whois(raw)
        assert result["status"].count("clientTransferProhibited") == 1


class TestDateParsing:
    def test_iso_format(self):
        dt = _parse_date("2024-01-15T00:00:00Z")
        assert dt is not None
        assert dt.year == 2024
        assert dt.month == 1

    def test_simple_date(self):
        dt = _parse_date("2024-01-15")
        assert dt is not None
        assert dt.day == 15

    def test_invalid_date_returns_none(self):
        assert _parse_date("not a date") is None

    def test_none_input(self):
        assert _parse_date(None) is None

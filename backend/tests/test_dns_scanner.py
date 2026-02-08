"""Tests for the DNS scanner module — provider identification logic."""

from app.services.dns_scanner import (
    identify_cdn_from_headers,
    identify_cloud_from_cnames,
    identify_dns_providers,
)


class TestDNSProviderIdentification:
    def test_cloudflare_ns_detected(self):
        ns_records = ["asa.ns.cloudflare.com", "bob.ns.cloudflare.com"]
        providers = identify_dns_providers(ns_records)
        assert len(providers) == 1
        assert providers[0]["provider_name"] == "Cloudflare"
        assert providers[0]["provider_type"] == "dns"

    def test_route53_ns_detected(self):
        ns_records = ["ns-123.awsdns-45.org", "ns-456.awsdns-67.net"]
        providers = identify_dns_providers(ns_records)
        assert any(p["provider_name"] == "Amazon Route 53" for p in providers)

    def test_unknown_ns_returns_empty(self):
        ns_records = ["ns1.someunknownprovider.xyz"]
        providers = identify_dns_providers(ns_records)
        assert len(providers) == 0

    def test_deduplicates_providers(self):
        ns_records = ["a.ns.cloudflare.com", "b.ns.cloudflare.com"]
        providers = identify_dns_providers(ns_records)
        names = [p["provider_name"] for p in providers]
        assert names.count("Cloudflare") == 1


class TestCNAMECloudIdentification:
    def test_aws_cname_detected(self):
        cnames = ["d123.cloudfront.net"]
        providers = identify_cloud_from_cnames(cnames)
        assert any("CloudFront" in p["provider_name"] for p in providers)

    def test_azure_cname_detected(self):
        cnames = ["myapp.azurewebsites.net"]
        providers = identify_cloud_from_cnames(cnames)
        assert any("Azure" in p["provider_name"] for p in providers)

    def test_heroku_cname_detected(self):
        cnames = ["myapp.herokuapp.com"]
        providers = identify_cloud_from_cnames(cnames)
        assert any("Heroku" in p["provider_name"] for p in providers)

    def test_unknown_cname_returns_empty(self):
        cnames = ["something.randomdomain.com"]
        providers = identify_cloud_from_cnames(cnames)
        assert len(providers) == 0

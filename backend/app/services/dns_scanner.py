"""DNS and infrastructure scanning service.

Scans a target domain's public DNS records, HTTP headers, and CNAME chains
to identify CDN, cloud, DNS, and hosting providers.
"""

import logging
import socket
from urllib.parse import urlparse

import dns.resolver
import httpx

from app.data.providers import (
    CDN_HEADERS,
    CNAME_PROVIDERS,
    DNS_PROVIDERS,
)

logger = logging.getLogger(__name__)

# Timeout for external lookups
_TIMEOUT = 10


def _resolve_dns(domain: str) -> dict:
    """Resolve A, AAAA, NS, MX, and CNAME records for a domain."""
    results: dict[str, list[str]] = {
        "a": [],
        "aaaa": [],
        "ns": [],
        "mx": [],
        "cname": [],
        "txt": [],
    }
    resolver = dns.resolver.Resolver()
    resolver.lifetime = _TIMEOUT

    for rtype in ("A", "AAAA", "NS", "MX", "CNAME", "TXT"):
        try:
            answers = resolver.resolve(domain, rtype)
            for rdata in answers:
                results[rtype.lower()].append(str(rdata).rstrip("."))
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.resolver.Timeout,
            dns.exception.DNSException,
        ):
            pass

    return results


def identify_dns_providers(ns_records: list[str]) -> list[dict]:
    """Match NS records against known DNS provider patterns."""
    providers: list[dict] = []
    seen = set()
    for ns in ns_records:
        ns_lower = ns.lower()
        for suffix, provider_name in DNS_PROVIDERS.items():
            if suffix in ns_lower and provider_name not in seen:
                seen.add(provider_name)
                providers.append({
                    "provider_name": provider_name,
                    "provider_type": "dns",
                    "details": {"nameserver": ns},
                })
    return providers


def identify_cdn_from_headers(domain: str) -> list[dict]:
    """Probe HTTP(S) headers to detect CDN providers."""
    providers: list[dict] = []
    seen = set()

    try:
        with httpx.Client(timeout=_TIMEOUT, follow_redirects=True) as client:
            resp = client.head(f"https://{domain}")
            headers = {k.lower(): v.lower() for k, v in resp.headers.items()}
    except Exception:
        logger.debug("HTTP probe failed for %s, trying HTTP", domain)
        try:
            with httpx.Client(timeout=_TIMEOUT, follow_redirects=True) as client:
                resp = client.head(f"http://{domain}")
                headers = {k.lower(): v.lower() for k, v in resp.headers.items()}
        except Exception:
            return providers

    for header_name, patterns in CDN_HEADERS.items():
        header_val = headers.get(header_name, "")
        for pattern, cdn_name in patterns.items():
            if pattern == "" and header_name in headers:
                if cdn_name not in seen:
                    seen.add(cdn_name)
                    providers.append({
                        "provider_name": cdn_name,
                        "provider_type": "cdn",
                        "details": {"detected_via": f"header:{header_name}"},
                    })
            elif pattern and pattern in header_val:
                if cdn_name not in seen:
                    seen.add(cdn_name)
                    providers.append({
                        "provider_name": cdn_name,
                        "provider_type": "cdn",
                        "details": {"detected_via": f"header:{header_name}={pattern}"},
                    })

    return providers


def identify_cloud_from_cnames(cname_records: list[str]) -> list[dict]:
    """Match CNAME records to cloud / hosting providers."""
    providers: list[dict] = []
    seen = set()
    for cname in cname_records:
        cname_lower = cname.lower()
        for suffix, provider_name in CNAME_PROVIDERS.items():
            if suffix in cname_lower and provider_name not in seen:
                seen.add(provider_name)
                providers.append({
                    "provider_name": provider_name,
                    "provider_type": "cloud",
                    "details": {"cname": cname},
                })
    return providers


def resolve_ip_geo(ip: str) -> dict:
    """Best-effort geolocation of an IP address.

    In production this would use a geolocation database (MaxMind, etc.).
    For MVP we return a placeholder.
    """
    try:
        hostname = socket.getfqdn(ip)
    except Exception:
        hostname = ip

    # Crude region heuristic based on hostname patterns
    region = "unknown"
    hl = hostname.lower()
    if "us-east" in hl or "iad" in hl or "dca" in hl:
        region = "US East"
    elif "us-west" in hl or "sfo" in hl or "sjc" in hl or "lax" in hl:
        region = "US West"
    elif "eu" in hl or "fra" in hl or "ams" in hl or "lhr" in hl:
        region = "Europe"
    elif "ap" in hl or "nrt" in hl or "sin" in hl or "hkg" in hl:
        region = "Asia Pacific"

    return {"ip": ip, "hostname": hostname, "region": region}


def scan_domain(domain: str) -> dict:
    """Run a full infrastructure scan on a domain.

    Returns a dict with:
      - dns_records: raw DNS data
      - dependencies: list of identified provider dependencies
      - ip_geolocations: geographic data for resolved IPs
    """
    domain = domain.lower().strip()
    if domain.startswith("http"):
        domain = urlparse(domain).netloc or domain

    dns_records = _resolve_dns(domain)

    dependencies: list[dict] = []
    dependencies.extend(identify_dns_providers(dns_records["ns"]))
    dependencies.extend(identify_cdn_from_headers(domain))
    dependencies.extend(identify_cloud_from_cnames(dns_records["cname"]))

    # Also check www subdomain for additional CDN signals
    www_domain = f"www.{domain}"
    www_records = _resolve_dns(www_domain)
    dependencies.extend(identify_cloud_from_cnames(www_records["cname"]))

    # De-duplicate dependencies
    seen_names = set()
    unique_deps = []
    for dep in dependencies:
        if dep["provider_name"] not in seen_names:
            seen_names.add(dep["provider_name"])
            unique_deps.append(dep)

    # IP geolocation
    all_ips = dns_records["a"] + dns_records["aaaa"]
    geolocations = [resolve_ip_geo(ip) for ip in all_ips[:20]]

    return {
        "dns_records": dns_records,
        "dependencies": unique_deps,
        "ip_geolocations": geolocations,
    }

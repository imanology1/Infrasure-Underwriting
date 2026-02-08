"""SSL/TLS certificate and cipher assessment.

Scans a domain's TLS configuration to evaluate certificate health,
protocol support, and cipher strength — all key indicators of security
maturity that correlate with cyber insurance claim likelihood.
"""

import logging
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

_TIMEOUT = 10


def _get_cert_info(domain: str, port: int = 443) -> dict[str, Any] | None:
    """Connect to domain over TLS and retrieve certificate details."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                protocol = ssock.version()
                return {
                    "cert": cert,
                    "cipher": cipher,
                    "protocol": protocol,
                }
    except Exception as exc:
        logger.warning("TLS connection to %s:%d failed: %s", domain, port, exc)
        return None


def _parse_cert_dates(cert: dict) -> tuple[datetime | None, datetime | None]:
    """Extract notBefore / notAfter from a certificate dict."""
    fmt = "%b %d %H:%M:%S %Y %Z"
    not_before = None
    not_after = None
    try:
        not_before = datetime.strptime(cert["notBefore"], fmt).replace(tzinfo=timezone.utc)
    except (KeyError, ValueError):
        pass
    try:
        not_after = datetime.strptime(cert["notAfter"], fmt).replace(tzinfo=timezone.utc)
    except (KeyError, ValueError):
        pass
    return not_before, not_after


def _check_protocol_support(domain: str) -> dict[str, bool]:
    """Probe for deprecated TLS protocol support (TLS 1.0, 1.1)."""
    results: dict[str, bool] = {}
    deprecated_protocols = {
        "TLSv1": ssl.TLSVersion.TLSv1,
        "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    }
    for name, version in deprecated_protocols.items():
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain):
                    results[name] = True
        except Exception:
            results[name] = False
    return results


def scan_ssl(domain: str) -> dict[str, Any]:
    """Run a full SSL/TLS assessment on a domain.

    Returns:
        dict with certificate details, protocol info, findings, and score.
    """
    result: dict[str, Any] = {
        "has_ssl": False,
        "certificate": {},
        "protocol": None,
        "cipher": None,
        "deprecated_protocols": {},
        "findings": [],
        "score": 0.0,
    }

    info = _get_cert_info(domain)
    if info is None:
        result["findings"].append({
            "category": "SSL/TLS",
            "description": f"Could not establish TLS connection to {domain}:443. Site may not support HTTPS.",
            "severity": "critical",
            "affected_provider": None,
        })
        result["score"] = 0.0
        return result

    result["has_ssl"] = True
    result["protocol"] = info["protocol"]
    result["cipher"] = {
        "name": info["cipher"][0] if info["cipher"] else None,
        "protocol": info["cipher"][1] if info["cipher"] else None,
        "bits": info["cipher"][2] if info["cipher"] else None,
    }

    cert = info["cert"]
    not_before, not_after = _parse_cert_dates(cert)
    now = datetime.now(timezone.utc)

    # Certificate metadata
    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    san_list = [
        entry[1] for entry in cert.get("subjectAltName", ()) if entry[0] == "DNS"
    ]

    result["certificate"] = {
        "subject": subject.get("commonName", ""),
        "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else None,
        "days_until_expiry": (not_after - now).days if not_after else None,
        "san_count": len(san_list),
        "serial_number": cert.get("serialNumber", ""),
    }

    # --- Score calculation (0-100) ---
    score = 100.0
    findings = result["findings"]

    # 1. Certificate expiration
    if not_after:
        days_left = (not_after - now).days
        if days_left < 0:
            score -= 40
            findings.append({
                "category": "SSL/TLS",
                "description": f"Certificate EXPIRED {abs(days_left)} days ago. This is a critical negligence indicator.",
                "severity": "critical",
                "affected_provider": None,
            })
        elif days_left < 14:
            score -= 25
            findings.append({
                "category": "SSL/TLS",
                "description": f"Certificate expires in {days_left} days. Imminent expiration risk.",
                "severity": "high",
                "affected_provider": None,
            })
        elif days_left < 30:
            score -= 10
            findings.append({
                "category": "SSL/TLS",
                "description": f"Certificate expires in {days_left} days. Should renew soon.",
                "severity": "medium",
                "affected_provider": None,
            })

    # 2. Protocol version
    if info["protocol"] in ("TLSv1", "TLSv1.1"):
        score -= 25
        findings.append({
            "category": "SSL/TLS",
            "description": f"Negotiated deprecated protocol {info['protocol']}. Vulnerable to known attacks.",
            "severity": "high",
            "affected_provider": None,
        })
    elif info["protocol"] == "TLSv1.2":
        pass  # acceptable
    elif info["protocol"] == "TLSv1.3":
        score += 0  # already at baseline

    # 3. Cipher strength
    cipher_bits = info["cipher"][2] if info["cipher"] else 0
    if cipher_bits and cipher_bits < 128:
        score -= 20
        findings.append({
            "category": "SSL/TLS",
            "description": f"Weak cipher strength ({cipher_bits} bits). Minimum 128-bit recommended.",
            "severity": "high",
            "affected_provider": None,
        })

    # 4. Deprecated protocol support
    deprecated = _check_protocol_support(domain)
    result["deprecated_protocols"] = deprecated
    for proto, supported in deprecated.items():
        if supported:
            score -= 15
            findings.append({
                "category": "SSL/TLS",
                "description": f"Server still accepts deprecated {proto} connections. Should be disabled.",
                "severity": "medium",
                "affected_provider": None,
            })

    # 5. Self-signed certificate check
    if subject.get("commonName") == issuer.get("commonName", "__no_match__"):
        if issuer.get("organizationName") is None:
            score -= 20
            findings.append({
                "category": "SSL/TLS",
                "description": "Certificate appears to be self-signed. Not trusted by browsers.",
                "severity": "high",
                "affected_provider": None,
            })

    result["score"] = max(0.0, min(100.0, round(score, 1)))
    return result

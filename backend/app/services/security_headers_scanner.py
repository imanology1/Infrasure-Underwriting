"""HTTP security headers scanner.

Evaluates a domain's HTTP response headers for security best practices.
These headers are passive indicators of an organization's security maturity —
companies that implement CSP, HSTS, and other headers properly tend to have
better overall security practices, which correlates with lower claim rates.
"""

import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)

_TIMEOUT = 10

# Headers to check and their scoring weight
SECURITY_HEADERS = {
    "strict-transport-security": {
        "name": "HSTS (Strict-Transport-Security)",
        "weight": 20,
        "description": "Enforces HTTPS connections, preventing protocol downgrade attacks.",
        "severity_if_missing": "high",
    },
    "content-security-policy": {
        "name": "Content-Security-Policy",
        "weight": 20,
        "description": "Prevents XSS and data injection attacks by controlling resource loading.",
        "severity_if_missing": "high",
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "weight": 10,
        "description": "Prevents clickjacking by controlling iframe embedding.",
        "severity_if_missing": "medium",
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "weight": 10,
        "description": "Prevents MIME-type sniffing attacks.",
        "severity_if_missing": "low",
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "weight": 5,
        "description": "Controls how much referrer information is shared with other sites.",
        "severity_if_missing": "low",
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "weight": 10,
        "description": "Controls browser feature access (camera, microphone, geolocation).",
        "severity_if_missing": "low",
    },
    "x-xss-protection": {
        "name": "X-XSS-Protection",
        "weight": 5,
        "description": "Legacy XSS filter (superseded by CSP but still useful).",
        "severity_if_missing": "low",
    },
}

# HSTS quality checks
_HSTS_MIN_MAX_AGE = 15768000  # 6 months in seconds


def _fetch_headers(domain: str) -> dict[str, str] | None:
    """Fetch HTTP response headers from a domain."""
    for scheme in ("https", "http"):
        try:
            with httpx.Client(timeout=_TIMEOUT, follow_redirects=True) as client:
                resp = client.get(f"{scheme}://{domain}")
                return {k.lower(): v for k, v in resp.headers.items()}
        except Exception:
            continue
    return None


def _evaluate_hsts(header_value: str) -> list[dict]:
    """Evaluate HSTS header quality."""
    findings = []
    parts = [p.strip().lower() for p in header_value.split(";")]

    max_age = 0
    for part in parts:
        if part.startswith("max-age="):
            try:
                max_age = int(part.split("=")[1])
            except ValueError:
                pass

    if max_age < _HSTS_MIN_MAX_AGE:
        findings.append({
            "category": "Security Headers",
            "description": f"HSTS max-age is {max_age}s (< 6 months). Recommend at least 15768000s.",
            "severity": "medium",
            "affected_provider": None,
        })

    if "includesubdomains" not in parts:
        findings.append({
            "category": "Security Headers",
            "description": "HSTS does not include 'includeSubDomains'. Subdomains are not protected.",
            "severity": "low",
            "affected_provider": None,
        })

    if "preload" not in parts:
        findings.append({
            "category": "Security Headers",
            "description": "HSTS is not preload-eligible. Consider adding 'preload' directive.",
            "severity": "low",
            "affected_provider": None,
        })

    return findings


def _evaluate_csp(header_value: str) -> list[dict]:
    """Evaluate Content-Security-Policy quality."""
    findings = []
    val_lower = header_value.lower()

    if "'unsafe-inline'" in val_lower:
        findings.append({
            "category": "Security Headers",
            "description": "CSP allows 'unsafe-inline', significantly weakening XSS protection.",
            "severity": "medium",
            "affected_provider": None,
        })

    if "'unsafe-eval'" in val_lower:
        findings.append({
            "category": "Security Headers",
            "description": "CSP allows 'unsafe-eval', enabling potential code injection.",
            "severity": "medium",
            "affected_provider": None,
        })

    if "default-src" not in val_lower and "script-src" not in val_lower:
        findings.append({
            "category": "Security Headers",
            "description": "CSP lacks both 'default-src' and 'script-src' directives.",
            "severity": "medium",
            "affected_provider": None,
        })

    return findings


def scan_security_headers(domain: str) -> dict[str, Any]:
    """Scan HTTP security headers and score the results.

    Returns:
        dict with headers_present, headers_missing, findings, and score (0-100).
    """
    result: dict[str, Any] = {
        "headers_present": {},
        "headers_missing": [],
        "findings": [],
        "score": 0.0,
    }

    headers = _fetch_headers(domain)
    if headers is None:
        result["findings"].append({
            "category": "Security Headers",
            "description": f"Could not fetch HTTP headers from {domain}.",
            "severity": "high",
            "affected_provider": None,
        })
        return result

    score = 0.0
    bonus = 0.0

    for header_key, meta in SECURITY_HEADERS.items():
        if header_key in headers:
            result["headers_present"][meta["name"]] = headers[header_key]
            score += meta["weight"]

            # Deep evaluation of key headers
            if header_key == "strict-transport-security":
                hsts_findings = _evaluate_hsts(headers[header_key])
                result["findings"].extend(hsts_findings)
                if hsts_findings:
                    score -= 5  # quality penalty

            if header_key == "content-security-policy":
                csp_findings = _evaluate_csp(headers[header_key])
                result["findings"].extend(csp_findings)
                if csp_findings:
                    score -= len(csp_findings) * 3
        else:
            result["headers_missing"].append(meta["name"])
            result["findings"].append({
                "category": "Security Headers",
                "description": f"Missing {meta['name']}: {meta['description']}",
                "severity": meta["severity_if_missing"],
                "affected_provider": None,
            })

    # Bonus: check for HTTPS redirect
    try:
        with httpx.Client(timeout=_TIMEOUT, follow_redirects=False) as client:
            resp = client.get(f"http://{domain}")
            if resp.status_code in (301, 302, 307, 308):
                location = resp.headers.get("location", "")
                if location.startswith("https://"):
                    bonus += 10
                    result["headers_present"]["HTTP→HTTPS Redirect"] = location
    except Exception:
        pass

    # Bonus: check for server header information leakage
    server = headers.get("server", "")
    if server:
        # Penalize overly verbose server headers that reveal version info
        import re
        if re.search(r"\d+\.\d+", server):
            result["findings"].append({
                "category": "Security Headers",
                "description": f"Server header reveals version info: '{server}'. Consider removing version details.",
                "severity": "low",
                "affected_provider": None,
            })
            score -= 5

    result["score"] = max(0.0, min(100.0, round(score + bonus, 1)))
    return result

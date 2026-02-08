"""Third-party supply chain dependency scanner.

Analyzes a domain's web pages to identify external JavaScript dependencies,
third-party services, and tracking/analytics providers. Supply chain attacks
(e.g., Magecart, compromised CDN-hosted libraries) are a growing category
of cyber insurance claims.

This scanner fetches the domain's HTML and identifies:
  - External JavaScript sources (CDN-hosted libraries, analytics)
  - Third-party iframes and embedded content
  - External API calls and resource references
  - Known vulnerable library patterns
"""

import logging
import re
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)

_TIMEOUT = 15

# Known risky or frequently-targeted third-party patterns
SUPPLY_CHAIN_RISK_PATTERNS = {
    "polyfill.io": {
        "risk": "critical",
        "reason": "polyfill.io was compromised in 2024, serving malicious code to millions of sites.",
    },
    "cdn.jsdelivr.net": {
        "risk": "low",
        "reason": "Popular open-source CDN. Verify specific library versions.",
    },
    "cdnjs.cloudflare.com": {
        "risk": "low",
        "reason": "Cloudflare-hosted CDN. Generally reliable.",
    },
    "unpkg.com": {
        "risk": "medium",
        "reason": "Open npm CDN. Any npm package can be served, including malicious ones.",
    },
    "cdn.bootcss.com": {
        "risk": "high",
        "reason": "Chinese CDN that has been flagged for serving modified libraries.",
    },
}

# Analytics and tracking providers (not risky per se, but relevant for data flow)
TRACKING_PROVIDERS = {
    "google-analytics.com": "Google Analytics",
    "googletagmanager.com": "Google Tag Manager",
    "facebook.net": "Meta Pixel",
    "connect.facebook.net": "Meta Pixel",
    "bat.bing.com": "Microsoft Advertising",
    "snap.licdn.com": "LinkedIn Insight",
    "static.hotjar.com": "Hotjar",
    "cdn.segment.com": "Segment",
    "cdn.amplitude.com": "Amplitude",
    "cdn.mxpnl.com": "Mixpanel",
    "js.intercomcdn.com": "Intercom",
    "widget.intercom.io": "Intercom",
    "js.stripe.com": "Stripe",
    "js.braintreegateway.com": "Braintree",
    "challenges.cloudflare.com": "Cloudflare Turnstile",
    "www.google.com/recaptcha": "Google reCAPTCHA",
    "hcaptcha.com": "hCaptcha",
    "sentry.io": "Sentry",
    "cdn.cookielaw.org": "OneTrust",
    "consent.cookiebot.com": "Cookiebot",
}


def _fetch_page(domain: str) -> tuple[str, dict[str, str]] | None:
    """Fetch the main page HTML content."""
    for scheme in ("https", "http"):
        try:
            with httpx.Client(timeout=_TIMEOUT, follow_redirects=True) as client:
                resp = client.get(f"{scheme}://{domain}")
                headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.text, headers
        except Exception:
            continue
    return None


def _extract_external_scripts(html: str, domain: str) -> list[dict]:
    """Extract all external <script src="..."> references."""
    scripts = []
    seen = set()
    pattern = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)

    for match in pattern.finditer(html):
        src = match.group(1).strip()
        if src.startswith("//"):
            src = f"https:{src}"
        if not src.startswith("http"):
            continue

        parsed = urlparse(src)
        host = parsed.hostname or ""

        # Skip same-domain scripts
        if domain in host:
            continue

        if src not in seen:
            seen.add(src)
            scripts.append({
                "url": src,
                "host": host,
                "path": parsed.path,
            })

    return scripts


def _extract_external_resources(html: str, domain: str) -> list[dict]:
    """Extract external CSS, images, iframes, and link references."""
    resources = []
    seen = set()

    patterns = [
        (r'<link[^>]+href=["\']([^"\']+)["\']', "stylesheet/link"),
        (r'<iframe[^>]+src=["\']([^"\']+)["\']', "iframe"),
        (r'<img[^>]+src=["\']([^"\']+)["\']', "image"),
    ]

    for pattern, resource_type in patterns:
        for match in re.finditer(pattern, html, re.IGNORECASE):
            url = match.group(1).strip()
            if url.startswith("//"):
                url = f"https:{url}"
            if not url.startswith("http"):
                continue

            parsed = urlparse(url)
            host = parsed.hostname or ""
            if domain in host:
                continue

            if url not in seen:
                seen.add(url)
                resources.append({
                    "url": url,
                    "host": host,
                    "type": resource_type,
                })

    return resources


def _classify_dependencies(scripts: list[dict], resources: list[dict]) -> dict[str, Any]:
    """Classify external dependencies into categories."""
    trackers = []
    cdn_libraries = []
    other = []
    risky = []

    all_items = [(s, "script") for s in scripts] + [(r, r["type"]) for r in resources]

    for item, item_type in all_items:
        host = item.get("host", "")
        classified = False

        # Check tracking providers
        for pattern, provider_name in TRACKING_PROVIDERS.items():
            if pattern in host:
                trackers.append({**item, "provider": provider_name, "item_type": item_type})
                classified = True
                break

        # Check risky supply chain
        if not classified:
            for pattern, risk_info in SUPPLY_CHAIN_RISK_PATTERNS.items():
                if pattern in host:
                    risky.append({
                        **item,
                        "risk_level": risk_info["risk"],
                        "reason": risk_info["reason"],
                        "item_type": item_type,
                    })
                    classified = True
                    break

        if not classified and item_type == "script":
            cdn_libraries.append(item)
        elif not classified:
            other.append(item)

    return {
        "trackers": trackers,
        "cdn_libraries": cdn_libraries,
        "risky_dependencies": risky,
        "other_external": other,
    }


def scan_supply_chain(domain: str) -> dict[str, Any]:
    """Run supply chain dependency assessment.

    Returns:
        dict with external scripts, trackers, risky deps, findings, and score (0-100).
    """
    result: dict[str, Any] = {
        "external_scripts_count": 0,
        "external_resources_count": 0,
        "tracker_count": 0,
        "unique_third_party_hosts": 0,
        "classifications": {},
        "findings": [],
        "score": 100.0,
    }

    page = _fetch_page(domain)
    if page is None:
        result["findings"].append({
            "category": "Supply Chain",
            "description": f"Could not fetch page content from {domain}.",
            "severity": "medium",
            "affected_provider": None,
        })
        result["score"] = 50.0
        return result

    html, _headers = page

    scripts = _extract_external_scripts(html, domain)
    resources = _extract_external_resources(html, domain)
    classifications = _classify_dependencies(scripts, resources)

    result["external_scripts_count"] = len(scripts)
    result["external_resources_count"] = len(resources)
    result["tracker_count"] = len(classifications["trackers"])
    result["classifications"] = {
        "trackers": [{"provider": t["provider"], "host": t["host"]} for t in classifications["trackers"]],
        "cdn_libraries": [{"host": c["host"], "path": c.get("path", "")} for c in classifications["cdn_libraries"]],
        "risky_dependencies": classifications["risky_dependencies"],
    }

    unique_hosts = {s["host"] for s in scripts} | {r["host"] for r in resources}
    result["unique_third_party_hosts"] = len(unique_hosts)

    findings = result["findings"]
    score = 100.0

    # Risky dependencies
    for dep in classifications["risky_dependencies"]:
        severity = dep["risk_level"]
        penalty = {"critical": 30, "high": 15, "medium": 5, "low": 2}.get(severity, 5)
        score -= penalty
        findings.append({
            "category": "Supply Chain",
            "description": f"Risky dependency: {dep['host']} — {dep['reason']}",
            "severity": severity,
            "affected_provider": dep["host"],
        })

    # Excessive external scripts (attack surface indicator)
    if len(scripts) > 20:
        score -= 15
        findings.append({
            "category": "Supply Chain",
            "description": f"{len(scripts)} external scripts detected. Large attack surface for supply chain compromise.",
            "severity": "medium",
            "affected_provider": None,
        })
    elif len(scripts) > 10:
        score -= 5
        findings.append({
            "category": "Supply Chain",
            "description": f"{len(scripts)} external scripts detected. Moderate third-party dependency.",
            "severity": "low",
            "affected_provider": None,
        })

    # Third-party host diversity (too many unique hosts = more risk)
    if len(unique_hosts) > 15:
        score -= 10
        findings.append({
            "category": "Supply Chain",
            "description": f"Content loaded from {len(unique_hosts)} unique third-party domains. Each is a potential compromise vector.",
            "severity": "medium",
            "affected_provider": None,
        })

    # Subresource Integrity check (look for SRI in script tags)
    sri_pattern = re.compile(r'<script[^>]+integrity=["\']sha', re.IGNORECASE)
    sri_count = len(sri_pattern.findall(html))
    if scripts and sri_count == 0:
        score -= 10
        findings.append({
            "category": "Supply Chain",
            "description": "No Subresource Integrity (SRI) hashes found on external scripts. Cannot detect tampered CDN resources.",
            "severity": "medium",
            "affected_provider": None,
        })
    elif scripts and sri_count < len(scripts):
        score -= 5
        findings.append({
            "category": "Supply Chain",
            "description": f"Only {sri_count}/{len(scripts)} external scripts have SRI hashes.",
            "severity": "low",
            "affected_provider": None,
        })

    result["score"] = max(0.0, min(100.0, round(score, 1)))
    return result

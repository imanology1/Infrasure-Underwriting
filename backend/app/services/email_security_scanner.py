"""Deep email security posture scanner.

Email compromise (BEC) is the single largest category of cyber insurance
claims.  This module goes beyond simple SPF/DMARC presence checks to
evaluate the actual enforcement level and configuration quality.
"""

import logging
import re
from typing import Any

import dns.resolver

logger = logging.getLogger(__name__)

_TIMEOUT = 10


def _query_txt(domain: str) -> list[str]:
    """Query TXT records for a domain."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = _TIMEOUT
    try:
        answers = resolver.resolve(domain, "TXT")
        return [str(rdata).strip('"') for rdata in answers]
    except Exception:
        return []


def _query_mx(domain: str) -> list[str]:
    """Query MX records for a domain."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = _TIMEOUT
    try:
        answers = resolver.resolve(domain, "MX")
        return [str(rdata).rstrip(".") for rdata in answers]
    except Exception:
        return []


def _parse_spf(domain: str) -> dict[str, Any]:
    """Parse and evaluate SPF record quality."""
    txt_records = _query_txt(domain)
    spf_records = [r for r in txt_records if r.startswith("v=spf1")]

    if not spf_records:
        return {
            "exists": False,
            "record": None,
            "mechanism": None,
            "strictness": "none",
            "issues": ["No SPF record found. Domain is vulnerable to email spoofing."],
        }

    if len(spf_records) > 1:
        issues = ["Multiple SPF records found — only one is allowed per RFC 7208. This causes unpredictable behavior."]
    else:
        issues = []

    record = spf_records[0]

    # Evaluate the 'all' mechanism
    strictness = "none"
    if record.endswith("-all"):
        strictness = "hard_fail"
    elif record.endswith("~all"):
        strictness = "soft_fail"
        issues.append("SPF uses ~all (soft fail). Recommend -all (hard fail) for maximum protection.")
    elif record.endswith("?all"):
        strictness = "neutral"
        issues.append("SPF uses ?all (neutral) — effectively no enforcement. This is almost as bad as no SPF.")
    elif record.endswith("+all"):
        strictness = "pass_all"
        issues.append("CRITICAL: SPF uses +all which allows ANY server to send email as this domain.")

    # Check for excessive includes (DNS lookup limit is 10)
    includes = re.findall(r"include:(\S+)", record)
    if len(includes) > 8:
        issues.append(f"SPF has {len(includes)} include mechanisms — close to the 10 DNS lookup limit. May cause failures.")

    return {
        "exists": True,
        "record": record,
        "include_count": len(includes),
        "strictness": strictness,
        "issues": issues,
    }


def _parse_dmarc(domain: str) -> dict[str, Any]:
    """Parse and evaluate DMARC record quality."""
    dmarc_domain = f"_dmarc.{domain}"
    txt_records = _query_txt(dmarc_domain)
    dmarc_records = [r for r in txt_records if "v=dmarc1" in r.lower()]

    if not dmarc_records:
        return {
            "exists": False,
            "record": None,
            "policy": "none",
            "subdomain_policy": "none",
            "reporting": False,
            "issues": ["No DMARC record found. Cannot enforce SPF/DKIM alignment or receive abuse reports."],
        }

    record = dmarc_records[0]
    issues = []

    # Extract policy
    policy_match = re.search(r"p=(\w+)", record)
    policy = policy_match.group(1).lower() if policy_match else "none"

    if policy == "none":
        issues.append("DMARC policy is 'none' — no enforcement. Spoofed emails will be delivered normally.")
    elif policy == "quarantine":
        issues.append("DMARC policy is 'quarantine' — spoofed emails go to spam. Consider upgrading to 'reject'.")

    # Extract subdomain policy
    sp_match = re.search(r"sp=(\w+)", record)
    subdomain_policy = sp_match.group(1).lower() if sp_match else policy

    # Check for reporting URIs
    has_rua = "rua=" in record
    has_ruf = "ruf=" in record
    if not has_rua:
        issues.append("DMARC has no aggregate reporting (rua=). Cannot monitor email authentication failures.")

    # Check percentage
    pct_match = re.search(r"pct=(\d+)", record)
    if pct_match:
        pct = int(pct_match.group(1))
        if pct < 100:
            issues.append(f"DMARC only applies to {pct}% of messages. Recommend pct=100 for full coverage.")

    return {
        "exists": True,
        "record": record,
        "policy": policy,
        "subdomain_policy": subdomain_policy,
        "reporting": has_rua,
        "forensic_reporting": has_ruf,
        "issues": issues,
    }


def _check_dkim(domain: str) -> dict[str, Any]:
    """Check for common DKIM selectors."""
    common_selectors = [
        "default", "google", "selector1", "selector2",
        "k1", "s1", "s2", "dkim", "mail",
        "mandrill", "everlytickey1", "smtp",
    ]
    found = []
    for selector in common_selectors:
        dkim_domain = f"{selector}._domainkey.{domain}"
        records = _query_txt(dkim_domain)
        if records:
            found.append({"selector": selector, "record_preview": records[0][:80]})

    return {
        "selectors_found": found,
        "has_dkim": len(found) > 0,
    }


def _check_mx_security(domain: str) -> dict[str, Any]:
    """Evaluate MX record configuration."""
    mx_records = _query_mx(domain)
    issues = []

    if not mx_records:
        return {
            "mx_records": [],
            "issues": ["No MX records found. Domain cannot receive email."],
        }

    # Check for well-known email providers
    providers = set()
    for mx in mx_records:
        mx_lower = mx.lower()
        if "google" in mx_lower or "googlemail" in mx_lower:
            providers.add("Google Workspace")
        elif "outlook" in mx_lower or "microsoft" in mx_lower:
            providers.add("Microsoft 365")
        elif "mimecast" in mx_lower:
            providers.add("Mimecast")
        elif "proofpoint" in mx_lower:
            providers.add("Proofpoint")
        elif "barracuda" in mx_lower:
            providers.add("Barracuda")

    if len(mx_records) == 1:
        issues.append("Only 1 MX record — no mail server redundancy.")

    return {
        "mx_records": mx_records,
        "mx_count": len(mx_records),
        "email_providers": list(providers),
        "issues": issues,
    }


def scan_email_security(domain: str) -> dict[str, Any]:
    """Run comprehensive email security assessment.

    Returns:
        dict with SPF, DMARC, DKIM, MX analysis, findings, and score (0-100).
    """
    spf = _parse_spf(domain)
    dmarc = _parse_dmarc(domain)
    dkim = _check_dkim(domain)
    mx = _check_mx_security(domain)

    findings: list[dict] = []
    score = 0.0

    # SPF scoring (0-30)
    if spf["exists"]:
        if spf["strictness"] == "hard_fail":
            score += 30
        elif spf["strictness"] == "soft_fail":
            score += 20
        elif spf["strictness"] == "neutral":
            score += 5
        # pass_all gets 0
        for issue in spf["issues"]:
            sev = "critical" if "+all" in issue else ("medium" if "~all" in issue else "low")
            findings.append({
                "category": "Email Security",
                "description": issue,
                "severity": sev,
                "affected_provider": None,
            })
    else:
        findings.append({
            "category": "Email Security",
            "description": "No SPF record found. Domain is vulnerable to email spoofing.",
            "severity": "high",
            "affected_provider": None,
        })

    # DMARC scoring (0-35)
    if dmarc["exists"]:
        if dmarc["policy"] == "reject":
            score += 35
        elif dmarc["policy"] == "quarantine":
            score += 25
        elif dmarc["policy"] == "none":
            score += 10
        for issue in dmarc["issues"]:
            sev = "high" if "none" in issue.lower() and "policy" in issue.lower() else "medium"
            findings.append({
                "category": "Email Security",
                "description": issue,
                "severity": sev,
                "affected_provider": None,
            })
    else:
        findings.append({
            "category": "Email Security",
            "description": "No DMARC record found. Cannot enforce email authentication.",
            "severity": "high",
            "affected_provider": None,
        })

    # DKIM scoring (0-20)
    if dkim["has_dkim"]:
        score += 20
    else:
        findings.append({
            "category": "Email Security",
            "description": "No DKIM selectors found among common patterns. Email authenticity cannot be verified.",
            "severity": "medium",
            "affected_provider": None,
        })

    # MX scoring (0-15)
    if mx.get("mx_records"):
        score += 10
        if mx["mx_count"] >= 2:
            score += 5
        for issue in mx["issues"]:
            findings.append({
                "category": "Email Security",
                "description": issue,
                "severity": "low",
                "affected_provider": None,
            })
    else:
        for issue in mx["issues"]:
            findings.append({
                "category": "Email Security",
                "description": issue,
                "severity": "medium",
                "affected_provider": None,
            })

    return {
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim,
        "mx": mx,
        "findings": findings,
        "score": max(0.0, min(100.0, round(score, 1))),
    }

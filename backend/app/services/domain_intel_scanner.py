"""Domain intelligence scanner.

Evaluates domain registration health, WHOIS data, and certificate
transparency logs. Domain hygiene is a strong signal of organizational
security maturity — companies that let domains expire, use privacy-masked
WHOIS on corporate domains, or have no registrar lock are higher risk.
"""

import logging
import re
import socket
from datetime import datetime, timezone
from typing import Any

import httpx

logger = logging.getLogger(__name__)

_TIMEOUT = 10


def _whois_query(domain: str) -> str | None:
    """Perform a raw WHOIS query over TCP port 43."""
    # Determine WHOIS server for the TLD
    tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
    whois_servers = {
        "com": "whois.verisign-grs.com",
        "net": "whois.verisign-grs.com",
        "org": "whois.pir.org",
        "io": "whois.nic.io",
        "co": "whois.nic.co",
        "dev": "whois.nic.google",
        "app": "whois.nic.google",
        "ai": "whois.nic.ai",
    }
    server = whois_servers.get(tld, f"whois.nic.{tld}")

    try:
        with socket.create_connection((server, 43), timeout=_TIMEOUT) as sock:
            sock.sendall(f"{domain}\r\n".encode())
            response = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
            return response.decode("utf-8", errors="replace")
    except Exception as exc:
        logger.warning("WHOIS query for %s failed: %s", domain, exc)
        return None


def _parse_whois(raw: str) -> dict[str, Any]:
    """Extract key fields from raw WHOIS text."""
    data: dict[str, Any] = {
        "registrar": None,
        "creation_date": None,
        "expiration_date": None,
        "updated_date": None,
        "status": [],
        "name_servers": [],
        "dnssec": None,
    }

    patterns = {
        "registrar": r"(?i)registrar:\s*(.+)",
        "creation_date": r"(?i)(?:creation date|created):\s*(.+)",
        "expiration_date": r"(?i)(?:expir(?:y|ation) date|registry expiry date):\s*(.+)",
        "updated_date": r"(?i)(?:updated date|last updated):\s*(.+)",
    }

    for key, pattern in patterns.items():
        match = re.search(pattern, raw)
        if match:
            data[key] = match.group(1).strip()

    # Domain status
    for match in re.finditer(r"(?i)(?:domain )?status:\s*(.+)", raw):
        status = match.group(1).strip().split()[0]  # take first word (e.g., "clientTransferProhibited")
        if status not in data["status"]:
            data["status"].append(status)

    # Nameservers
    for match in re.finditer(r"(?i)name server:\s*(.+)", raw):
        ns = match.group(1).strip().lower().rstrip(".")
        if ns not in data["name_servers"]:
            data["name_servers"].append(ns)

    # DNSSEC
    dnssec_match = re.search(r"(?i)dnssec:\s*(.+)", raw)
    if dnssec_match:
        data["dnssec"] = dnssec_match.group(1).strip()

    return data


def _parse_date(date_str: str | None) -> datetime | None:
    """Best-effort date parsing from WHOIS text."""
    if not date_str:
        return None
    # Try common formats
    for fmt in (
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%d-%b-%Y",
    ):
        try:
            return datetime.strptime(date_str.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def scan_domain_intel(domain: str) -> dict[str, Any]:
    """Run domain intelligence assessment.

    Returns:
        dict with registration data, domain age, expiration status,
        registrar lock status, DNSSEC, findings, and score (0-100).
    """
    result: dict[str, Any] = {
        "whois": {},
        "domain_age_days": None,
        "days_until_expiry": None,
        "registrar_lock": False,
        "dnssec_enabled": False,
        "findings": [],
        "score": 50.0,  # baseline for domains we can't fully assess
    }

    raw_whois = _whois_query(domain)
    if raw_whois is None:
        result["findings"].append({
            "category": "Domain Intelligence",
            "description": f"Could not retrieve WHOIS data for {domain}.",
            "severity": "medium",
            "affected_provider": None,
        })
        return result

    whois = _parse_whois(raw_whois)
    result["whois"] = {
        "registrar": whois["registrar"],
        "creation_date": whois["creation_date"],
        "expiration_date": whois["expiration_date"],
        "status_flags": whois["status"],
        "dnssec": whois["dnssec"],
    }

    findings = result["findings"]
    now = datetime.now(timezone.utc)
    score = 60.0

    # --- Domain age ---
    creation = _parse_date(whois["creation_date"])
    if creation:
        age_days = (now - creation).days
        result["domain_age_days"] = age_days
        if age_days < 90:
            score -= 20
            findings.append({
                "category": "Domain Intelligence",
                "description": f"Domain is only {age_days} days old. Very new domains are higher risk for fraud.",
                "severity": "high",
                "affected_provider": None,
            })
        elif age_days < 365:
            score -= 5
            findings.append({
                "category": "Domain Intelligence",
                "description": f"Domain is less than 1 year old ({age_days} days). Relatively new.",
                "severity": "low",
                "affected_provider": None,
            })
        elif age_days > 3650:  # 10+ years
            score += 10

    # --- Expiration ---
    expiry = _parse_date(whois["expiration_date"])
    if expiry:
        days_left = (expiry - now).days
        result["days_until_expiry"] = days_left
        if days_left < 0:
            score -= 30
            findings.append({
                "category": "Domain Intelligence",
                "description": f"Domain registration EXPIRED {abs(days_left)} days ago.",
                "severity": "critical",
                "affected_provider": whois["registrar"],
            })
        elif days_left < 30:
            score -= 15
            findings.append({
                "category": "Domain Intelligence",
                "description": f"Domain expires in {days_left} days. Risk of accidental loss.",
                "severity": "high",
                "affected_provider": whois["registrar"],
            })
        elif days_left < 90:
            score -= 5
            findings.append({
                "category": "Domain Intelligence",
                "description": f"Domain expires in {days_left} days. Should renew soon.",
                "severity": "medium",
                "affected_provider": whois["registrar"],
            })
        elif days_left > 365:
            score += 10  # multi-year registration signals commitment

    # --- Registrar lock ---
    lock_statuses = {"clienttransferprohibited", "servertransferprohibited", "clientdeleteprohibited"}
    current_statuses = {s.lower() for s in whois["status"]}
    has_lock = bool(current_statuses & lock_statuses)
    result["registrar_lock"] = has_lock
    if has_lock:
        score += 10
    else:
        findings.append({
            "category": "Domain Intelligence",
            "description": "No registrar lock detected. Domain could be transferred without authorization.",
            "severity": "medium",
            "affected_provider": whois["registrar"],
        })

    # --- DNSSEC ---
    dnssec_val = (whois["dnssec"] or "").lower()
    dnssec_enabled = "signed" in dnssec_val or "yes" in dnssec_val
    result["dnssec_enabled"] = dnssec_enabled
    if dnssec_enabled:
        score += 10
    else:
        findings.append({
            "category": "Domain Intelligence",
            "description": "DNSSEC is not enabled. DNS responses can be spoofed.",
            "severity": "medium",
            "affected_provider": None,
        })

    result["score"] = max(0.0, min(100.0, round(score, 1)))
    return result

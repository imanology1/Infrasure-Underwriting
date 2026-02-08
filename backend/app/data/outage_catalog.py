"""Historical outage catalog used for exposure scoring.

In production this would be populated from a database and refreshed from
external feeds.  This seed data covers notable real-world incidents that
underwriters would care about.
"""

HISTORICAL_OUTAGES: list[dict] = [
    {
        "id": "aws-us-east-1-2021-12",
        "title": "AWS us-east-1 outage (Dec 2021)",
        "provider": "AWS",
        "region": "us-east-1",
        "severity": "major",
        "duration_hours": 7,
        "date": "2021-12-07",
        "description": "Major AWS outage affecting us-east-1, impacting thousands of sites and services.",
    },
    {
        "id": "cloudflare-2022-06",
        "title": "Cloudflare outage (Jun 2022)",
        "provider": "Cloudflare",
        "region": "global",
        "severity": "major",
        "duration_hours": 1.5,
        "date": "2022-06-21",
        "description": "Cloudflare configuration error caused widespread outages across major websites.",
    },
    {
        "id": "fastly-2021-06",
        "title": "Fastly global outage (Jun 2021)",
        "provider": "Fastly",
        "region": "global",
        "severity": "major",
        "duration_hours": 1,
        "date": "2021-06-08",
        "description": "Fastly CDN outage took down major websites including Amazon, Reddit, and Gov.uk.",
    },
    {
        "id": "azure-2023-01",
        "title": "Azure WAN outage (Jan 2023)",
        "provider": "Microsoft Azure",
        "region": "global",
        "severity": "major",
        "duration_hours": 5,
        "date": "2023-01-25",
        "description": "Azure WAN connectivity issues caused widespread outage affecting multiple regions.",
    },
    {
        "id": "gcp-2022-11",
        "title": "Google Cloud europe-west9 (Nov 2022)",
        "provider": "Google Cloud",
        "region": "europe-west9",
        "severity": "moderate",
        "duration_hours": 12,
        "date": "2022-11-15",
        "description": "Cooling failure in Google Cloud Paris region causing partial service disruption.",
    },
    {
        "id": "akamai-2021-07",
        "title": "Akamai DNS outage (Jul 2021)",
        "provider": "Akamai",
        "region": "global",
        "severity": "major",
        "duration_hours": 1,
        "date": "2021-07-22",
        "description": "Akamai Edge DNS issue took down major banking and airline websites globally.",
    },
    {
        "id": "aws-us-east-1-2023-06",
        "title": "AWS Lambda/S3 degradation (Jun 2023)",
        "provider": "AWS",
        "region": "us-east-1",
        "severity": "moderate",
        "duration_hours": 3,
        "date": "2023-06-13",
        "description": "Elevated errors in Lambda and S3 in us-east-1 causing cascading failures.",
    },
    {
        "id": "cloudflare-2024-11",
        "title": "Cloudflare API & Dashboard outage (Nov 2024)",
        "provider": "Cloudflare",
        "region": "global",
        "severity": "moderate",
        "duration_hours": 2,
        "date": "2024-11-02",
        "description": "Cloudflare dashboard and API experienced degraded performance and errors.",
    },
    {
        "id": "azure-2024-07",
        "title": "Azure / CrowdStrike global outage (Jul 2024)",
        "provider": "Microsoft Azure",
        "region": "global",
        "severity": "catastrophic",
        "duration_hours": 24,
        "date": "2024-07-19",
        "description": "CrowdStrike faulty update caused BSOD on millions of Windows machines, impacting Azure services globally.",
    },
    {
        "id": "route53-2024-06",
        "title": "Route 53 resolution issues (Jun 2024)",
        "provider": "Amazon Route 53",
        "region": "global",
        "severity": "moderate",
        "duration_hours": 2,
        "date": "2024-06-12",
        "description": "Intermittent DNS resolution failures for Route 53 hosted zones.",
    },
]


def get_outages_for_providers(provider_names: list[str]) -> list[dict]:
    """Return historical outages that affected any of the given providers."""
    matches = []
    for outage in HISTORICAL_OUTAGES:
        for name in provider_names:
            if name.lower() in outage["provider"].lower():
                matches.append(outage)
                break
    return matches

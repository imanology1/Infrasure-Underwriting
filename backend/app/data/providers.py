"""Known provider identification data.

This module contains IP ranges, ASN numbers, and nameserver patterns used to
identify which CDN, cloud, DNS, and transit providers a target domain relies on.
In production these would be refreshed periodically from authoritative sources.
"""

# Nameserver suffix → provider name mapping for DNS identification
DNS_PROVIDERS: dict[str, str] = {
    "cloudflare.com": "Cloudflare",
    "awsdns": "Amazon Route 53",
    "azure-dns": "Microsoft Azure DNS",
    "googledomains.com": "Google Domains",
    "google.com": "Google Cloud DNS",
    "ultradns.com": "UltraDNS (Neustar)",
    "dynect.net": "Dyn (Oracle)",
    "domaincontrol.com": "GoDaddy",
    "ns1.net": "NS1",
    "akamai.net": "Akamai",
    "registrar-servers.com": "Namecheap",
}

# HTTP response header patterns → CDN identification
CDN_HEADERS: dict[str, dict[str, str]] = {
    "server": {
        "cloudflare": "Cloudflare",
        "akamaighost": "Akamai",
        "amazons3": "Amazon S3",
        "cloudfront": "Amazon CloudFront",
        "fastly": "Fastly",
        "varnish": "Fastly",
        "netlify": "Netlify",
        "vercel": "Vercel",
        "keycdn": "KeyCDN",
        "stackpath": "StackPath",
        "sucuri": "Sucuri",
    },
    "x-cdn": {
        "cloudflare": "Cloudflare",
        "incapsula": "Imperva (Incapsula)",
        "akamai": "Akamai",
    },
    "x-served-by": {
        "cache-": "Fastly",
    },
    "cf-ray": {
        "": "Cloudflare",  # presence of header means Cloudflare
    },
    "x-amz-cf-id": {
        "": "Amazon CloudFront",
    },
}

# CNAME suffix patterns → Cloud / hosting provider
CNAME_PROVIDERS: dict[str, str] = {
    "amazonaws.com": "AWS",
    "cloudfront.net": "Amazon CloudFront",
    "elb.amazonaws.com": "AWS ELB",
    "s3.amazonaws.com": "Amazon S3",
    "azurewebsites.net": "Microsoft Azure",
    "azure.com": "Microsoft Azure",
    "cloudapp.azure.com": "Microsoft Azure",
    "trafficmanager.net": "Azure Traffic Manager",
    "googleapis.com": "Google Cloud",
    "appspot.com": "Google App Engine",
    "firebaseapp.com": "Google Firebase",
    "fastly.net": "Fastly",
    "netlify.app": "Netlify",
    "vercel.app": "Vercel",
    "herokuapp.com": "Heroku",
    "wpengine.com": "WP Engine",
    "pantheonsite.io": "Pantheon",
    "shopify.com": "Shopify",
    "squarespace.com": "Squarespace",
}

# Well-known ASN → provider mapping
ASN_PROVIDERS: dict[int, str] = {
    13335: "Cloudflare",
    16509: "Amazon (AWS)",
    14618: "Amazon (AWS)",
    8075: "Microsoft (Azure)",
    15169: "Google Cloud",
    396982: "Google Cloud",
    20940: "Akamai",
    54113: "Fastly",
    13238: "Yandex",
    32934: "Meta (Facebook)",
    36459: "GitHub",
    46489: "Twitch (Amazon)",
    2906: "Netflix",
    714: "Apple",
    32590: "Valve (Steam)",
}

# Major cloud provider regions for geographic analysis
CLOUD_REGIONS: dict[str, list[str]] = {
    "AWS": [
        "us-east-1", "us-east-2", "us-west-1", "us-west-2",
        "eu-west-1", "eu-west-2", "eu-central-1",
        "ap-southeast-1", "ap-northeast-1",
    ],
    "Azure": [
        "eastus", "eastus2", "westus", "westus2",
        "westeurope", "northeurope",
        "southeastasia", "eastasia",
    ],
    "GCP": [
        "us-central1", "us-east1", "us-west1",
        "europe-west1", "europe-west2",
        "asia-east1", "asia-southeast1",
    ],
}

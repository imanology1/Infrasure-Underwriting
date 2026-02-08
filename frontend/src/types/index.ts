export interface User {
  id: string
  email: string
  full_name: string
  role: string
  is_active: boolean
  organization_id: string
  created_at: string
}

export interface AssessmentSummary {
  id: string
  domain: string
  company_name: string | null
  resilience_score: number | null
  status: string
  created_at: string
}

export interface AssessmentDetail extends AssessmentSummary {
  industry: string | null
  dependency_diversity_score: number | null
  spof_risk_score: number | null
  geographic_distribution_score: number | null
  historical_outage_score: number | null
  routing_health_score: number | null
  infrastructure_data: {
    dependencies: Dependency[]
    ip_geolocations: GeoLocation[]
    dns_summary: {
      a_records: string[]
      ns_records: string[]
      mx_records: string[]
    }
    extended_scores?: Record<string, { score: number }>
    ssl_tls?: SSLData
    security_headers?: SecurityHeadersData
    email_security?: EmailSecurityData
    supply_chain?: SupplyChainData
    domain_intel?: DomainIntelData
  } | null
  spof_findings: Finding[] | null
  outage_history: Finding[] | null
  error_message: string | null
  completed_at: string | null
  organization_id: string
  created_by: string
}

export interface Dependency {
  provider_name: string
  provider_type: string
  details: Record<string, string>
}

export interface GeoLocation {
  ip: string
  hostname: string
  region: string
}

export interface Finding {
  category: string
  description: string
  severity: string
  affected_provider: string | null
}

export interface SSLData {
  has_ssl: boolean
  certificate?: {
    subject: string
    issuer: string
    not_after: string | null
    days_until_expiry: number | null
    san_count: number
  }
  protocol: string | null
  cipher?: { name: string; bits: number }
  deprecated_protocols?: Record<string, boolean>
}

export interface SecurityHeadersData {
  headers_present: Record<string, string>
  headers_missing: string[]
}

export interface EmailSecurityData {
  spf?: { exists: boolean; strictness: string; record: string | null }
  dmarc?: { exists: boolean; policy: string; reporting: boolean }
  dkim?: { has_dkim: boolean; selectors_found: { selector: string }[] }
  mx?: { mx_records: string[]; mx_count: number; email_providers: string[] }
}

export interface SupplyChainData {
  external_scripts_count: number
  tracker_count: number
  unique_third_party_hosts: number
  classifications?: {
    trackers: { provider: string; host: string }[]
    risky_dependencies: { host: string; risk_level: string; reason: string }[]
  }
}

export interface DomainIntelData {
  whois?: { registrar: string; creation_date: string; expiration_date: string }
  domain_age_days: number | null
  days_until_expiry: number | null
  registrar_lock: boolean
  dnssec_enabled: boolean
}

export interface PortfolioSummary {
  total_assessments: number
  average_resilience_score: number | null
  high_risk_count: number
  medium_risk_count: number
  low_risk_count: number
  top_provider_concentrations: ProviderConcentration[]
}

export interface ProviderConcentration {
  provider: string
  count: number
  pct: number
}

export interface CopilotResponse {
  query: string
  tool_used: string
  result: any
  summary: string
}

export interface RiskInsight {
  type: string
  title: string
  detail: string
}

export interface InsightsResponse {
  assessment_id: string
  domain: string
  score: number
  insights: RiskInsight[]
  similar_companies: { domain: string; company_name: string; resilience_score: number; similarity_score: number }[]
  portfolio_context: Record<string, any>
}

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

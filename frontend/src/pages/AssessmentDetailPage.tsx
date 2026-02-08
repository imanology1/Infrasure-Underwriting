import { useEffect, useState, FormEvent } from 'react'
import { useParams } from 'react-router-dom'
import { getAssessment, getInsights, queryCopilot } from '../services/api'
import type { AssessmentDetail, InsightsResponse, CopilotResponse, RiskInsight } from '../types'
import ScoreBadge from '../components/ScoreBadge'
import FindingsTable from '../components/FindingsTable'

/* ---------- helper components ---------- */

function SubScore({ label, score }: { label: string; score: number | null }) {
  const barWidth = score !== null ? `${score}%` : '0%'
  const barColor =
    score === null
      ? 'bg-gray-200'
      : score >= 70
        ? 'bg-green-400'
        : score >= 40
          ? 'bg-yellow-400'
          : 'bg-red-400'

  return (
    <div className="mb-3">
      <div className="flex justify-between text-sm mb-1">
        <span className="text-gray-700">{label}</span>
        <span className="font-semibold">{score !== null ? score.toFixed(0) : 'N/A'}</span>
      </div>
      <div className="w-full bg-gray-200 rounded-full h-2">
        <div className={`${barColor} h-2 rounded-full transition-all`} style={{ width: barWidth }} />
      </div>
    </div>
  )
}

function StatusPill({ present }: { present: boolean }) {
  return present ? (
    <span className="inline-block text-xs font-medium px-2 py-0.5 rounded bg-green-100 text-green-800">Present</span>
  ) : (
    <span className="inline-block text-xs font-medium px-2 py-0.5 rounded bg-red-100 text-red-700">Missing</span>
  )
}

function InsightCard({ insight }: { insight: RiskInsight }) {
  const typeColors: Record<string, string> = {
    critical: 'border-red-400 bg-red-50',
    warning: 'border-yellow-400 bg-yellow-50',
    info: 'border-blue-400 bg-blue-50',
    positive: 'border-green-400 bg-green-50',
    benchmark: 'border-purple-400 bg-purple-50',
  }
  const cls = typeColors[insight.type] || 'border-gray-300 bg-gray-50'

  return (
    <div className={`border-l-4 rounded-r-lg p-4 ${cls}`}>
      <p className="font-semibold text-sm">{insight.title}</p>
      <p className="text-sm text-gray-700 mt-1">{insight.detail}</p>
    </div>
  )
}

function SectionCard({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="bg-white border border-gray-200 rounded-xl p-6">
      <h2 className="text-lg font-semibold mb-4">{title}</h2>
      {children}
    </div>
  )
}

/* ---------- main page component ---------- */

export default function AssessmentDetailPage() {
  const { id } = useParams<{ id: string }>()
  const [assessment, setAssessment] = useState<AssessmentDetail | null>(null)
  const [insights, setInsights] = useState<InsightsResponse | null>(null)
  const [error, setError] = useState('')

  // Copilot state
  const [copilotQuery, setCopilotQuery] = useState('')
  const [copilotResult, setCopilotResult] = useState<CopilotResponse | null>(null)
  const [copilotLoading, setCopilotLoading] = useState(false)

  useEffect(() => {
    if (!id) return
    getAssessment(id)
      .then(setAssessment)
      .catch(() => setError('Failed to load assessment.'))

    getInsights(id)
      .then(setInsights)
      .catch(() => {}) // insights are optional
  }, [id])

  if (error) return <p className="text-red-600">{error}</p>
  if (!assessment) return <p className="text-gray-500">Loading...</p>

  const infra = assessment.infrastructure_data
  const deps = infra?.dependencies || []
  const allFindings = [
    ...(assessment.spof_findings || []),
    ...(assessment.outage_history || []),
  ]

  // Extended scan data
  const extScores = infra?.extended_scores
  const ssl = infra?.ssl_tls
  const headers = infra?.security_headers
  const email = infra?.email_security
  const supply = infra?.supply_chain
  const domainIntel = infra?.domain_intel

  const hasExtended = !!(ssl || headers || email || supply || domainIntel)

  async function handleCopilotSubmit(e: FormEvent) {
    e.preventDefault()
    if (!copilotQuery.trim()) return
    setCopilotLoading(true)
    try {
      const result = await queryCopilot(copilotQuery, id)
      setCopilotResult(result)
    } catch {
      setCopilotResult(null)
    } finally {
      setCopilotLoading(false)
    }
  }

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-bold">{assessment.domain}</h1>
          {assessment.company_name && (
            <p className="text-gray-500">{assessment.company_name}</p>
          )}
          {assessment.industry && (
            <p className="text-xs text-gray-400 mt-1">Industry: {assessment.industry}</p>
          )}
        </div>
        <ScoreBadge score={assessment.resilience_score} size="lg" />
      </div>

      {/* AI Insights */}
      {insights && insights.insights.length > 0 && (
        <SectionCard title="AI Risk Insights">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {insights.insights.map((ins, i) => (
              <InsightCard key={i} insight={ins} />
            ))}
          </div>
          {insights.similar_companies.length > 0 && (
            <div className="mt-4 pt-4 border-t border-gray-100">
              <h3 className="text-sm font-semibold text-gray-600 mb-2">Similar Companies</h3>
              <div className="flex flex-wrap gap-2">
                {insights.similar_companies.map((c, i) => (
                  <span key={i} className="text-xs bg-gray-100 px-2 py-1 rounded">
                    {c.company_name || c.domain} — Score: {c.resilience_score?.toFixed(0) ?? 'N/A'}
                  </span>
                ))}
              </div>
            </div>
          )}
        </SectionCard>
      )}

      {/* Score Breakdown */}
      <SectionCard title="Score Breakdown">
        <div className={hasExtended ? 'grid grid-cols-1 md:grid-cols-2 gap-6' : ''}>
          <div>
            <h3 className="text-sm font-semibold text-gray-500 mb-3 uppercase tracking-wide">
              Infrastructure Resilience
            </h3>
            <SubScore label="Dependency Diversity" score={assessment.dependency_diversity_score} />
            <SubScore label="Single Point of Failure Risk" score={assessment.spof_risk_score} />
            <SubScore label="Geographic Distribution" score={assessment.geographic_distribution_score} />
            <SubScore label="Historical Outage Exposure" score={assessment.historical_outage_score} />
            <SubScore label="Routing Health" score={assessment.routing_health_score} />
          </div>
          {hasExtended && (
            <div>
              <h3 className="text-sm font-semibold text-gray-500 mb-3 uppercase tracking-wide">
                Security Posture
              </h3>
              <SubScore label="SSL / TLS" score={extScores?.ssl_tls?.score ?? null} />
              <SubScore label="Security Headers" score={extScores?.security_headers?.score ?? null} />
              <SubScore label="Email Security" score={extScores?.email_security?.score ?? null} />
              <SubScore label="Supply Chain" score={extScores?.supply_chain?.score ?? null} />
              <SubScore label="Domain Intelligence" score={extScores?.domain_intel?.score ?? null} />
            </div>
          )}
        </div>
      </SectionCard>

      {/* SSL / TLS */}
      {ssl && (
        <SectionCard title="SSL / TLS Certificate">
          {ssl.has_ssl ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
              <div>
                <p className="text-gray-600">Subject</p>
                <p className="font-mono">{ssl.certificate?.subject || '—'}</p>
              </div>
              <div>
                <p className="text-gray-600">Issuer</p>
                <p className="font-mono">{ssl.certificate?.issuer || '—'}</p>
              </div>
              <div>
                <p className="text-gray-600">Protocol</p>
                <p className="font-medium">{ssl.protocol || '—'}</p>
              </div>
              <div>
                <p className="text-gray-600">Cipher</p>
                <p className="font-mono text-xs">{ssl.cipher ? `${ssl.cipher.name} (${ssl.cipher.bits}-bit)` : '—'}</p>
              </div>
              <div>
                <p className="text-gray-600">Expires</p>
                <p className={ssl.certificate?.days_until_expiry !== null && ssl.certificate?.days_until_expiry !== undefined && ssl.certificate.days_until_expiry < 30 ? 'text-red-600 font-semibold' : ''}>
                  {ssl.certificate?.not_after || '—'}
                  {ssl.certificate?.days_until_expiry !== null && ssl.certificate?.days_until_expiry !== undefined && ` (${ssl.certificate.days_until_expiry} days)`}
                </p>
              </div>
              <div>
                <p className="text-gray-600">SAN Count</p>
                <p>{ssl.certificate?.san_count ?? '—'}</p>
              </div>
              {ssl.deprecated_protocols && Object.keys(ssl.deprecated_protocols).length > 0 && (
                <div className="sm:col-span-2">
                  <p className="text-gray-600 mb-1">Deprecated Protocol Support</p>
                  <div className="flex gap-2">
                    {Object.entries(ssl.deprecated_protocols).map(([proto, supported]) => (
                      <span key={proto} className={`text-xs px-2 py-1 rounded ${supported ? 'bg-red-100 text-red-700' : 'bg-green-100 text-green-700'}`}>
                        {proto}: {supported ? 'Enabled' : 'Disabled'}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <p className="text-red-600 font-medium">No SSL/TLS detected — site is not encrypted.</p>
          )}
        </SectionCard>
      )}

      {/* Security Headers */}
      {headers && (
        <SectionCard title="Security Headers">
          <div className="space-y-2">
            {['Strict-Transport-Security', 'Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy', 'X-XSS-Protection'].map((h) => {
              const present = !!headers.headers_present[h]
              return (
                <div key={h} className="flex items-center justify-between text-sm border-b border-gray-100 pb-2">
                  <span className="font-mono text-gray-700">{h}</span>
                  <StatusPill present={present} />
                </div>
              )
            })}
          </div>
        </SectionCard>
      )}

      {/* Email Security */}
      {email && (
        <SectionCard title="Email Security">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
            <div className="border border-gray-200 rounded-lg p-3">
              <p className="text-gray-600 font-medium mb-1">SPF</p>
              {email.spf?.exists ? (
                <>
                  <StatusPill present />
                  <p className="mt-1 text-xs text-gray-500">Strictness: {email.spf.strictness}</p>
                </>
              ) : (
                <StatusPill present={false} />
              )}
            </div>
            <div className="border border-gray-200 rounded-lg p-3">
              <p className="text-gray-600 font-medium mb-1">DMARC</p>
              {email.dmarc?.exists ? (
                <>
                  <StatusPill present />
                  <p className="mt-1 text-xs text-gray-500">Policy: {email.dmarc.policy}</p>
                  <p className="text-xs text-gray-500">Reporting: {email.dmarc.reporting ? 'Yes' : 'No'}</p>
                </>
              ) : (
                <StatusPill present={false} />
              )}
            </div>
            <div className="border border-gray-200 rounded-lg p-3">
              <p className="text-gray-600 font-medium mb-1">DKIM</p>
              {email.dkim?.has_dkim ? (
                <>
                  <StatusPill present />
                  <p className="mt-1 text-xs text-gray-500">
                    {email.dkim.selectors_found.length} selector{email.dkim.selectors_found.length !== 1 ? 's' : ''} found
                  </p>
                </>
              ) : (
                <StatusPill present={false} />
              )}
            </div>
            <div className="border border-gray-200 rounded-lg p-3">
              <p className="text-gray-600 font-medium mb-1">MX Records</p>
              <p className="text-gray-800 font-semibold">{email.mx?.mx_count ?? 0}</p>
              {email.mx?.email_providers && email.mx.email_providers.length > 0 && (
                <p className="text-xs text-gray-500 mt-1">{email.mx.email_providers.join(', ')}</p>
              )}
            </div>
          </div>
        </SectionCard>
      )}

      {/* Supply Chain */}
      {supply && (
        <SectionCard title="Supply Chain Risk">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-center mb-4">
            <div className="bg-gray-50 rounded-lg p-3">
              <p className="text-2xl font-bold text-gray-800">{supply.external_scripts_count}</p>
              <p className="text-xs text-gray-500">External Scripts</p>
            </div>
            <div className="bg-gray-50 rounded-lg p-3">
              <p className="text-2xl font-bold text-gray-800">{supply.tracker_count}</p>
              <p className="text-xs text-gray-500">Trackers</p>
            </div>
            <div className="bg-gray-50 rounded-lg p-3">
              <p className="text-2xl font-bold text-gray-800">{supply.unique_third_party_hosts}</p>
              <p className="text-xs text-gray-500">3rd-Party Hosts</p>
            </div>
            <div className="bg-gray-50 rounded-lg p-3">
              <p className="text-2xl font-bold text-gray-800">
                {supply.classifications?.risky_dependencies?.length ?? 0}
              </p>
              <p className="text-xs text-gray-500">Risky Deps</p>
            </div>
          </div>
          {supply.classifications?.risky_dependencies && supply.classifications.risky_dependencies.length > 0 && (
            <div>
              <h3 className="text-sm font-semibold text-red-700 mb-2">Risky Dependencies</h3>
              {supply.classifications.risky_dependencies.map((rd, i) => (
                <div key={i} className="flex items-center gap-2 text-sm py-1 border-b border-gray-100">
                  <span className={`inline-block w-2 h-2 rounded-full ${rd.risk_level === 'critical' ? 'bg-red-500' : rd.risk_level === 'high' ? 'bg-orange-500' : 'bg-yellow-500'}`} />
                  <span className="font-mono text-xs">{rd.host}</span>
                  <span className="text-gray-500 text-xs">— {rd.reason}</span>
                </div>
              ))}
            </div>
          )}
        </SectionCard>
      )}

      {/* Domain Intelligence */}
      {domainIntel && (
        <SectionCard title="Domain Intelligence">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-sm">
            {domainIntel.whois && (
              <>
                <div>
                  <p className="text-gray-600">Registrar</p>
                  <p className="font-medium">{domainIntel.whois.registrar || '—'}</p>
                </div>
                <div>
                  <p className="text-gray-600">Created</p>
                  <p>{domainIntel.whois.creation_date || '—'}</p>
                </div>
                <div>
                  <p className="text-gray-600">Expires</p>
                  <p className={domainIntel.days_until_expiry !== null && domainIntel.days_until_expiry < 60 ? 'text-red-600 font-semibold' : ''}>
                    {domainIntel.whois.expiration_date || '—'}
                    {domainIntel.days_until_expiry !== null && ` (${domainIntel.days_until_expiry} days)`}
                  </p>
                </div>
              </>
            )}
            <div>
              <p className="text-gray-600">Domain Age</p>
              <p className={domainIntel.domain_age_days !== null && domainIntel.domain_age_days < 365 ? 'text-yellow-600 font-semibold' : ''}>
                {domainIntel.domain_age_days !== null ? `${domainIntel.domain_age_days} days` : '—'}
              </p>
            </div>
            <div>
              <p className="text-gray-600">Registrar Lock</p>
              <StatusPill present={domainIntel.registrar_lock} />
            </div>
            <div>
              <p className="text-gray-600">DNSSEC</p>
              <StatusPill present={domainIntel.dnssec_enabled} />
            </div>
          </div>
        </SectionCard>
      )}

      {/* Infrastructure Dependencies */}
      <SectionCard title="Infrastructure Dependencies">
        {deps.length === 0 ? (
          <p className="text-gray-400 text-sm">No dependencies detected.</p>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {deps.map((dep, i) => (
              <div key={i} className="border border-gray-200 rounded-lg px-4 py-3">
                <p className="font-medium text-gray-800">{dep.provider_name}</p>
                <p className="text-xs text-gray-500 uppercase">{dep.provider_type}</p>
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      {/* Findings */}
      <SectionCard title="Risk Findings">
        <FindingsTable findings={allFindings} title="" />
      </SectionCard>

      {/* DNS Summary */}
      {infra?.dns_summary && (
        <SectionCard title="DNS Summary">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-sm">
            <div>
              <h4 className="font-medium text-gray-600 mb-1">A Records</h4>
              {infra.dns_summary.a_records.map((r, i) => (
                <p key={i} className="text-gray-800 font-mono text-xs">{r}</p>
              ))}
            </div>
            <div>
              <h4 className="font-medium text-gray-600 mb-1">NS Records</h4>
              {infra.dns_summary.ns_records.map((r, i) => (
                <p key={i} className="text-gray-800 font-mono text-xs">{r}</p>
              ))}
            </div>
            <div>
              <h4 className="font-medium text-gray-600 mb-1">MX Records</h4>
              {infra.dns_summary.mx_records.map((r, i) => (
                <p key={i} className="text-gray-800 font-mono text-xs">{r}</p>
              ))}
            </div>
          </div>
        </SectionCard>
      )}

      {/* Copilot */}
      <SectionCard title="Underwriting Copilot">
        <form onSubmit={handleCopilotSubmit} className="flex gap-2 mb-4">
          <input
            type="text"
            value={copilotQuery}
            onChange={(e) => setCopilotQuery(e.target.value)}
            placeholder="Ask about this assessment, e.g. 'What are the top risks?'"
            className="flex-1 border border-gray-300 rounded-lg px-4 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-400"
          />
          <button
            type="submit"
            disabled={copilotLoading}
            className="bg-blue-600 text-white px-4 py-2 rounded-lg text-sm font-medium hover:bg-blue-700 disabled:opacity-50"
          >
            {copilotLoading ? 'Thinking...' : 'Ask'}
          </button>
        </form>
        {copilotResult && (
          <div className="bg-gray-50 rounded-lg p-4 text-sm">
            <p className="text-xs text-gray-400 mb-2">Tool used: {copilotResult.tool_used}</p>
            <p className="text-gray-800 whitespace-pre-line">{copilotResult.summary}</p>
          </div>
        )}
      </SectionCard>

      {/* Metadata */}
      <p className="text-xs text-gray-400">
        Assessment ID: {assessment.id} | Created:{' '}
        {new Date(assessment.created_at).toLocaleString()} | Completed:{' '}
        {assessment.completed_at
          ? new Date(assessment.completed_at).toLocaleString()
          : '—'}
      </p>
    </div>
  )
}

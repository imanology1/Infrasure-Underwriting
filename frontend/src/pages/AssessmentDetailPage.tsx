import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { getAssessment } from '../services/api'
import type { AssessmentDetail } from '../types'
import ScoreBadge from '../components/ScoreBadge'
import FindingsTable from '../components/FindingsTable'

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

export default function AssessmentDetailPage() {
  const { id } = useParams<{ id: string }>()
  const [assessment, setAssessment] = useState<AssessmentDetail | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!id) return
    getAssessment(id)
      .then(setAssessment)
      .catch(() => setError('Failed to load assessment.'))
  }, [id])

  if (error) return <p className="text-red-600">{error}</p>
  if (!assessment) return <p className="text-gray-500">Loading...</p>

  const deps = assessment.infrastructure_data?.dependencies || []
  const allFindings = [
    ...(assessment.spof_findings || []),
    ...(assessment.outage_history || []),
  ]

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

      {/* Sub-scores */}
      <div className="bg-white border border-gray-200 rounded-xl p-6">
        <h2 className="text-lg font-semibold mb-4">Score Breakdown</h2>
        <SubScore label="Dependency Diversity (30%)" score={assessment.dependency_diversity_score} />
        <SubScore label="Single Point of Failure Risk (25%)" score={assessment.spof_risk_score} />
        <SubScore label="Geographic Distribution (20%)" score={assessment.geographic_distribution_score} />
        <SubScore label="Historical Outage Exposure (15%)" score={assessment.historical_outage_score} />
        <SubScore label="Routing Health (10%)" score={assessment.routing_health_score} />
      </div>

      {/* Infrastructure Dependencies */}
      <div className="bg-white border border-gray-200 rounded-xl p-6">
        <h2 className="text-lg font-semibold mb-4">Infrastructure Dependencies</h2>
        {deps.length === 0 ? (
          <p className="text-gray-400 text-sm">No dependencies detected.</p>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {deps.map((dep, i) => (
              <div
                key={i}
                className="border border-gray-200 rounded-lg px-4 py-3"
              >
                <p className="font-medium text-gray-800">{dep.provider_name}</p>
                <p className="text-xs text-gray-500 uppercase">{dep.provider_type}</p>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Findings */}
      <div className="bg-white border border-gray-200 rounded-xl p-6">
        <FindingsTable findings={allFindings} title="Risk Findings" />
      </div>

      {/* DNS Summary */}
      {assessment.infrastructure_data?.dns_summary && (
        <div className="bg-white border border-gray-200 rounded-xl p-6">
          <h2 className="text-lg font-semibold mb-4">DNS Summary</h2>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-sm">
            <div>
              <h4 className="font-medium text-gray-600 mb-1">A Records</h4>
              {assessment.infrastructure_data.dns_summary.a_records.map((r, i) => (
                <p key={i} className="text-gray-800 font-mono text-xs">{r}</p>
              ))}
            </div>
            <div>
              <h4 className="font-medium text-gray-600 mb-1">NS Records</h4>
              {assessment.infrastructure_data.dns_summary.ns_records.map((r, i) => (
                <p key={i} className="text-gray-800 font-mono text-xs">{r}</p>
              ))}
            </div>
            <div>
              <h4 className="font-medium text-gray-600 mb-1">MX Records</h4>
              {assessment.infrastructure_data.dns_summary.mx_records.map((r, i) => (
                <p key={i} className="text-gray-800 font-mono text-xs">{r}</p>
              ))}
            </div>
          </div>
        </div>
      )}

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

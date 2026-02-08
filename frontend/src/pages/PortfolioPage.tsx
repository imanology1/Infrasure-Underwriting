import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  getPortfolioSummary,
  getPortfolioAssessments,
} from '../services/api'
import type { AssessmentSummary, PortfolioSummary } from '../types'
import ScoreBadge from '../components/ScoreBadge'

function StatCard({
  label,
  value,
  color,
}: {
  label: string
  value: string | number
  color?: string
}) {
  return (
    <div className="bg-white border border-gray-200 rounded-xl px-5 py-4">
      <p className="text-xs text-gray-500 uppercase tracking-wide mb-1">
        {label}
      </p>
      <p className={`text-2xl font-bold ${color || 'text-gray-800'}`}>
        {value}
      </p>
    </div>
  )
}

export default function PortfolioPage() {
  const [summary, setSummary] = useState<PortfolioSummary | null>(null)
  const [assessments, setAssessments] = useState<AssessmentSummary[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    Promise.all([
      getPortfolioSummary(),
      getPortfolioAssessments({ sort_by: 'resilience_score', sort_order: 'asc' }),
    ])
      .then(([s, a]) => {
        setSummary(s)
        setAssessments(a)
      })
      .catch(() => {})
      .finally(() => setLoading(false))
  }, [])

  if (loading) return <p className="text-gray-500">Loading portfolio...</p>

  return (
    <div className="space-y-8">
      <h1 className="text-2xl font-bold">Portfolio Overview</h1>

      {/* Stats row */}
      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          <StatCard label="Total Assessments" value={summary.total_assessments} />
          <StatCard
            label="Avg Resilience Score"
            value={
              summary.average_resilience_score !== null
                ? summary.average_resilience_score.toFixed(0)
                : 'N/A'
            }
          />
          <StatCard label="High Risk" value={summary.high_risk_count} color="text-red-600" />
          <StatCard label="Medium Risk" value={summary.medium_risk_count} color="text-yellow-600" />
          <StatCard label="Low Risk" value={summary.low_risk_count} color="text-green-600" />
        </div>
      )}

      {/* Provider concentration */}
      {summary && summary.top_provider_concentrations.length > 0 && (
        <div className="bg-white border border-gray-200 rounded-xl p-6">
          <h2 className="text-lg font-semibold mb-4">
            Top Provider Concentrations
          </h2>
          <div className="space-y-2">
            {summary.top_provider_concentrations.map((p) => (
              <div key={p.provider} className="flex items-center gap-3">
                <span className="w-40 text-sm text-gray-700 truncate">
                  {p.provider}
                </span>
                <div className="flex-1 bg-gray-100 rounded-full h-3">
                  <div
                    className="bg-brand-500 h-3 rounded-full"
                    style={{ width: `${Math.min(p.pct, 100)}%` }}
                  />
                </div>
                <span className="text-sm text-gray-500 w-20 text-right">
                  {p.count} ({p.pct}%)
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Assessment table */}
      <div className="bg-white border border-gray-200 rounded-xl p-6">
        <h2 className="text-lg font-semibold mb-4">All Assessed Companies</h2>
        {assessments.length === 0 ? (
          <p className="text-gray-400 text-sm">No completed assessments yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full text-sm">
              <thead className="bg-gray-50">
                <tr>
                  <th className="px-4 py-2 text-left font-medium text-gray-600">Domain</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-600">Company</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-600">Score</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-600">Date</th>
                  <th className="px-4 py-2"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100">
                {assessments.map((a) => (
                  <tr key={a.id} className="hover:bg-gray-50">
                    <td className="px-4 py-2 font-medium text-brand-700">{a.domain}</td>
                    <td className="px-4 py-2 text-gray-600">{a.company_name || '—'}</td>
                    <td className="px-4 py-2">
                      <ScoreBadge score={a.resilience_score} size="sm" />
                    </td>
                    <td className="px-4 py-2 text-gray-500">
                      {new Date(a.created_at).toLocaleDateString()}
                    </td>
                    <td className="px-4 py-2 text-right">
                      <Link
                        to={`/assessments/${a.id}`}
                        className="text-brand-600 hover:text-brand-800 text-sm font-medium"
                      >
                        View
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

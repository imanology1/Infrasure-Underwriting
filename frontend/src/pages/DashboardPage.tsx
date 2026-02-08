import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { listAssessments } from '../services/api'
import type { AssessmentSummary } from '../types'
import ScoreBadge from '../components/ScoreBadge'

export default function DashboardPage() {
  const [assessments, setAssessments] = useState<AssessmentSummary[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    listAssessments({ page_size: 10, sort_by: 'created_at', sort_order: 'desc' })
      .then(setAssessments)
      .catch(() => {})
      .finally(() => setLoading(false))
  }, [])

  return (
    <div>
      <div className="flex items-center justify-between mb-6">
        <h1 className="text-2xl font-bold">Dashboard</h1>
        <Link
          to="/assess"
          className="bg-brand-600 hover:bg-brand-700 text-white text-sm font-medium rounded-lg px-4 py-2 transition"
        >
          + New Assessment
        </Link>
      </div>

      {loading ? (
        <p className="text-gray-500">Loading recent assessments...</p>
      ) : assessments.length === 0 ? (
        <div className="text-center py-16 text-gray-400">
          <p className="text-lg mb-2">No assessments yet</p>
          <p className="text-sm">
            Run your first assessment to see internet resilience scores here.
          </p>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="min-w-full text-sm border border-gray-200 rounded-lg">
            <thead className="bg-gray-50">
              <tr>
                <th className="px-4 py-3 text-left font-medium text-gray-600">Domain</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">Company</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">Resilience Score</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">Date</th>
                <th className="px-4 py-3"></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {assessments.map((a) => (
                <tr key={a.id} className="hover:bg-gray-50">
                  <td className="px-4 py-3 font-medium text-brand-700">{a.domain}</td>
                  <td className="px-4 py-3 text-gray-600">{a.company_name || '—'}</td>
                  <td className="px-4 py-3">
                    <ScoreBadge score={a.resilience_score} size="sm" />
                  </td>
                  <td className="px-4 py-3 text-gray-500">
                    {new Date(a.created_at).toLocaleDateString()}
                  </td>
                  <td className="px-4 py-3 text-right">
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
  )
}

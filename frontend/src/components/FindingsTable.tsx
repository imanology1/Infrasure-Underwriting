import type { Finding } from '../types'

const SEVERITY_STYLES: Record<string, string> = {
  critical: 'bg-red-100 text-red-800',
  high: 'bg-orange-100 text-orange-800',
  medium: 'bg-yellow-100 text-yellow-800',
  low: 'bg-blue-100 text-blue-800',
}

interface Props {
  findings: Finding[]
  title?: string
}

export default function FindingsTable({ findings, title = 'Findings' }: Props) {
  if (!findings.length) return null

  return (
    <div>
      <h3 className="text-lg font-semibold mb-3">{title}</h3>
      <div className="overflow-x-auto">
        <table className="min-w-full text-sm border border-gray-200 rounded-lg">
          <thead className="bg-gray-50">
            <tr>
              <th className="px-4 py-2 text-left font-medium text-gray-600">Severity</th>
              <th className="px-4 py-2 text-left font-medium text-gray-600">Category</th>
              <th className="px-4 py-2 text-left font-medium text-gray-600">Description</th>
              <th className="px-4 py-2 text-left font-medium text-gray-600">Provider</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100">
            {findings.map((f, i) => (
              <tr key={i} className="hover:bg-gray-50">
                <td className="px-4 py-2">
                  <span
                    className={`inline-block px-2 py-0.5 rounded text-xs font-semibold ${
                      SEVERITY_STYLES[f.severity] || 'bg-gray-100 text-gray-600'
                    }`}
                  >
                    {f.severity.toUpperCase()}
                  </span>
                </td>
                <td className="px-4 py-2 text-gray-700">{f.category}</td>
                <td className="px-4 py-2 text-gray-700">{f.description}</td>
                <td className="px-4 py-2 text-gray-500">{f.affected_provider || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

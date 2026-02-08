interface ScoreBadgeProps {
  score: number | null
  size?: 'sm' | 'md' | 'lg'
}

function scoreColor(score: number): string {
  if (score >= 70) return 'bg-green-100 text-green-800 border-green-300'
  if (score >= 40) return 'bg-yellow-100 text-yellow-800 border-yellow-300'
  return 'bg-red-100 text-red-800 border-red-300'
}

function scoreLabel(score: number): string {
  if (score >= 70) return 'Low Risk'
  if (score >= 40) return 'Medium Risk'
  return 'High Risk'
}

const SIZE_CLASSES = {
  sm: 'text-xs px-2 py-0.5',
  md: 'text-sm px-3 py-1',
  lg: 'text-lg px-4 py-2 font-bold',
}

export default function ScoreBadge({ score, size = 'md' }: ScoreBadgeProps) {
  if (score === null || score === undefined) {
    return (
      <span className="inline-block rounded border border-gray-300 bg-gray-100 text-gray-500 text-sm px-3 py-1">
        N/A
      </span>
    )
  }

  return (
    <span
      className={`inline-block rounded border font-semibold ${scoreColor(score)} ${SIZE_CLASSES[size]}`}
      title={scoreLabel(score)}
    >
      {score.toFixed(0)} &mdash; {scoreLabel(score)}
    </span>
  )
}

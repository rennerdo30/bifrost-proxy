import { useId, useState } from 'react'

interface RoutePatternsProps {
  routeName: string
  patterns: string[]
}

const previewCount = 3

export function RoutePatterns({ routeName, patterns }: RoutePatternsProps) {
  const [expanded, setExpanded] = useState(false)
  const extraId = useId()
  const extraCount = patterns.length - previewCount
  const chips = patterns.map((pattern, index) => (
    <code key={index} className="break-all rounded bg-bifrost-bg px-2 py-0.5 font-mono text-xs text-bifrost-muted">
      {pattern}
    </code>
  ))

  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center gap-1">
        {chips.slice(0, previewCount)}
        {extraCount > 0 && (
          <button
            type="button"
            aria-controls={extraId}
            aria-expanded={expanded}
            aria-label={expanded ? `Show fewer patterns for ${routeName}` : `Show ${extraCount} more patterns for ${routeName}`}
            onClick={() => setExpanded(open => !open)}
            className="rounded px-1 py-0.5 text-xs text-bifrost-accent underline underline-offset-2 hover:text-bifrost-heading focus-visible:outline focus-visible:outline-2"
          >
            {expanded ? 'Show fewer' : `+${extraCount} more`}
          </button>
        )}
      </div>
      {extraCount > 0 && (
        <div id={extraId} hidden={!expanded} className={expanded ? 'flex flex-wrap gap-1' : undefined}>
          {chips.slice(previewCount)}
        </div>
      )}
    </div>
  )
}

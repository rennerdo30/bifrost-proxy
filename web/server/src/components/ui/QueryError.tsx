import { isUnauthorized, requestSignIn } from '../../api/client'

interface QueryErrorProps {
  /** What failed to load, e.g. "backends". */
  what: string
  error: unknown
  onRetry?: () => void
}

// QueryError is the standard failed-query state (the pattern Clients.tsx
// established): what failed, the actual error message, and a retry button.
// A 401 gets its own wording and a Sign in action instead of the raw
// "Unauthorized" body, which tells an operator nothing they can act on.
export function QueryError({ what, error, onRetry }: QueryErrorProps) {
  const needsSignIn = isUnauthorized(error)

  return (
    <div className="p-8 text-center" role="alert">
      <svg
        className={`w-12 h-12 mx-auto mb-4 opacity-70 ${needsSignIn ? 'text-bifrost-warning' : 'text-bifrost-error'}`}
        fill="none"
        viewBox="0 0 24 24"
        stroke="currentColor"
        aria-hidden="true"
      >
        {needsSignIn ? (
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z"
          />
        ) : (
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"
          />
        )}
      </svg>
      {needsSignIn ? (
        <>
          <p className="text-bifrost-heading font-medium">Sign in to view {what}</p>
          <p className="text-sm text-bifrost-muted mt-2">
            This server requires its API token (<code className="font-mono">api.token</code>).
          </p>
          <button type="button" onClick={requestSignIn} className="btn btn-primary mt-4">
            Sign in
          </button>
        </>
      ) : (
        <>
          <p className="text-bifrost-error font-medium">Failed to load {what}</p>
          <p className="text-sm text-bifrost-muted mt-2 break-words">
            {error instanceof Error ? error.message : 'An unexpected error occurred'}
          </p>
          {onRetry && (
            <button type="button" onClick={onRetry} className="btn btn-secondary mt-4">
              Try Again
            </button>
          )}
        </>
      )}
    </div>
  )
}

import { Link } from 'react-router-dom'
import { QueryError } from '../components/QueryError'
import { useToast } from '../components/Toast'
import { useStatus } from '../hooks/useStatus'

function proxyEndpoint(address?: string) {
  // Keep shell snippets safe even when the API returns a scoped IPv6 address.
  const match = address?.match(/^(?:\[([\da-f:.]+(?:%[\w.-]+)?)\]|([\w.-]*)):(\d+)$/i)
  if (!match) return undefined
  const [, ipv6, ipv4, port] = match
  if (Number(port) < 1 || Number(port) > 65535) return undefined

  const host = ipv6 === '::' ? '::1' : ipv6 || ipv4
  const localHost = !host || host === '0.0.0.0' ? '127.0.0.1' : host
  const authority = ipv6 ? `[${localHost}]:${port}` : `${localHost}:${port}`
  return { host: localHost, port, address: authority, urlAddress: authority.replace('%', '%25') }
}

function CopyButton({ label, value }: { label: string; value: string }) {
  const { showToast } = useToast()

  async function copy(button: HTMLButtonElement) {
    try {
      await navigator.clipboard.writeText(value)
    } catch {
      // A client dashboard served over plain HTTP may lack the Clipboard API.
      const field = document.createElement('textarea')
      field.value = value
      field.readOnly = true
      field.style.position = 'fixed'
      field.style.opacity = '0'
      document.body.appendChild(field)
      field.select()
      try {
        if (!document.execCommand('copy')) throw new Error('Copy unavailable')
      } catch {
        showToast('Could not copy. Select the text to copy it manually.', 'error')
        return
      } finally {
        field.remove()
        button.focus()
      }
    }
    showToast('Copied to clipboard', 'success')
  }

  return (
    <button type="button" className="btn btn-secondary shrink-0" aria-label={`Copy ${label}`}
      onClick={(event) => void copy(event.currentTarget)}>
      Copy
    </button>
  )
}

function CopyValue({ label, value, multiline = false }: { label: string; value: string; multiline?: boolean }) {
  return (
    <div className="flex items-start gap-3">
      {multiline ? (
        <pre className="min-w-0 flex-1 overflow-x-auto rounded-lg bg-bifrost-bg p-3 text-sm"><code>{value}</code></pre>
      ) : (
        <code className="min-w-0 flex-1 break-all rounded-lg bg-bifrost-bg p-2 text-sm">{value}</code>
      )}
      <CopyButton label={label} value={value} />
    </div>
  )
}

export function Setup() {
  const { data: status, error, isPending, refetch } = useStatus()
  const http = proxyEndpoint(status?.http_proxy)
  const socks = proxyEndpoint(status?.socks5_proxy)
  const httpURL = http && `http://${http.urlAddress}`

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-bold">Proxy Setup</h1>
        <a className="btn btn-secondary" href="https://bifrost.docs.renner.dev/features/system-proxy/"
          target="_blank" rel="noopener noreferrer">
          Website guide
        </a>
      </div>

      {isPending && <p role="status" className="text-bifrost-muted">Loading proxy addresses…</p>}
      {error && <QueryError what="proxy addresses" error={error} onRetry={() => void refetch()} />}
      {!error && status && (
        <>
          <section className="card space-y-4 p-4 sm:p-6">
            <h2 className="text-lg font-semibold">Addresses for your apps</h2>
            <p className="text-sm text-bifrost-muted">
              Use these addresses in apps running on the same device as the Bifrost client.
            </p>
            <dl className="grid gap-4 md:grid-cols-2">
              <div className="min-w-0 space-y-2">
                <dt className="font-medium">HTTP proxy</dt>
                <dd>{http
                  ? <CopyValue label="HTTP proxy address" value={http.address} />
                  : <span className="text-sm text-bifrost-muted">No active HTTP address</span>}</dd>
              </div>
              <div className="min-w-0 space-y-2">
                <dt className="font-medium">SOCKS5 proxy</dt>
                <dd>{socks
                  ? <CopyValue label="SOCKS5 proxy address" value={socks.address} />
                  : <span className="text-sm text-bifrost-muted">No active SOCKS5 address</span>}</dd>
              </div>
            </dl>
            <div className="border-t border-bifrost-border pt-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-medium">Upstream Bifrost server</h3>
                <Link className="text-sm text-bifrost-accent hover:underline" to="/settings">Server settings</Link>
              </div>
              <p className="mt-1 text-sm text-bifrost-muted">The server the Bifrost client connects to.</p>
              <div className="mt-2 max-w-lg">
                {status.server_address
                  ? <CopyValue label="upstream server address" value={status.server_address} />
                  : <span className="text-sm text-bifrost-muted">No server configured</span>}
              </div>
            </div>
          </section>

          {http && (
            <section className="card space-y-4 p-4 sm:p-6">
              <h2 className="text-lg font-semibold">System proxy settings</h2>
              <p className="text-sm text-bifrost-muted">
                Use host <code className="break-all text-bifrost-text">{http.host}</code> and port{' '}
                <code className="text-bifrost-text">{http.port}</code> for the HTTP proxy.
              </p>
              <dl className="space-y-3 text-sm">
                <div>
                  <dt className="font-medium">Windows</dt>
                  <dd className="text-bifrost-muted">Open <strong>Settings → Network &amp; internet → Proxy</strong>.
                    Under <strong>Manual proxy setup</strong>, select <strong>Set up</strong> and enable the proxy.</dd>
                </div>
                <div>
                  <dt className="font-medium">macOS</dt>
                  <dd className="text-bifrost-muted">Open <strong>System Settings → Network</strong> and select your
                    network service, then <strong>Details → Proxies</strong>. Use the same host and port for
                    <strong> Web Proxy (HTTP)</strong> and <strong>Secure Web Proxy (HTTPS)</strong>.</dd>
                </div>
                <div>
                  <dt className="font-medium">Linux (GNOME)</dt>
                  <dd className="text-bifrost-muted">Open <strong>Settings → Network → Network Proxy</strong> and
                    select <strong>Manual</strong>. Enter the same host and port for HTTP and HTTPS.</dd>
                </div>
              </dl>
            </section>
          )}

          {(httpURL || socks) && (
            <section className="card space-y-4 p-4 sm:p-6">
              <h2 className="text-lg font-semibold">Terminal and app settings</h2>
              {httpURL && (
                <>
                  <p className="text-sm text-bifrost-muted">
                    These environment variables apply to apps launched from the current shell that support them.
                  </p>
                  <div className="space-y-2">
                    <h3 className="text-sm font-medium">Windows PowerShell</h3>
                    <CopyValue label="PowerShell commands" multiline
                      value={`$env:http_proxy = '${httpURL}'\n$env:https_proxy = '${httpURL}'`} />
                  </div>
                  <div className="space-y-2">
                    <h3 className="text-sm font-medium">macOS and Linux (Bash or Zsh)</h3>
                    <CopyValue label="Bash or Zsh commands" multiline
                      value={`export http_proxy='${httpURL}'\nexport https_proxy='${httpURL}'`} />
                  </div>
                </>
              )}
              {socks && (
                <div className="space-y-2">
                  <h3 className="text-sm font-medium">SOCKS5</h3>
                  <p className="text-sm text-bifrost-muted">
                    In an app with SOCKS5 support, use host{' '}
                    <code className="break-all text-bifrost-text">{socks.host}</code> and port{' '}
                    <code className="text-bifrost-text">{socks.port}</code>.
                    Test with curl, or use curl.exe in Windows PowerShell.
                  </p>
                  <CopyValue label="SOCKS5 curl command" multiline
                    value={`curl --proxy 'socks5h://${socks.urlAddress}' https://example.com`} />
                </div>
              )}
            </section>
          )}
        </>
      )}
    </div>
  )
}

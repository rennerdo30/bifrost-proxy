import { t } from '../i18n';
import { StatusResponse, formatBytes } from '../hooks/useClient';

interface StatusIndicatorProps {
  status: StatusResponse | null;
  loading?: boolean;
}

function StatusIndicatorSkeleton() {
  return (
    <div className="card space-y-3 animate-pulse">
      {/* Server info skeleton */}
      <div className="flex items-center justify-between">
        <div className="h-3 bg-bifrost-border rounded w-12" />
        <div className="h-3 bg-bifrost-border rounded w-32" />
      </div>

      {/* HTTP Proxy skeleton */}
      <div className="flex items-center justify-between">
        <div className="h-3 bg-bifrost-border rounded w-20" />
        <div className="h-3 bg-bifrost-border rounded w-28" />
      </div>

      {/* SOCKS5 Proxy skeleton */}
      <div className="flex items-center justify-between">
        <div className="h-3 bg-bifrost-border rounded w-24" />
        <div className="h-3 bg-bifrost-border rounded w-28" />
      </div>

      {/* VPN Status skeleton */}
      <div className="flex items-center justify-between">
        <div className="h-3 bg-bifrost-border rounded w-16" />
        <div className="h-3 bg-bifrost-border rounded w-16" />
      </div>

      {/* Data transfer skeleton */}
      <div className="pt-2 border-t border-bifrost-border">
        <div className="flex items-center justify-between text-xs">
          <div className="h-3 bg-bifrost-border rounded w-14" />
          <div className="h-3 bg-bifrost-border rounded w-14" />
          <div className="h-3 bg-bifrost-border rounded w-16" />
        </div>
      </div>
    </div>
  );
}

export function StatusIndicator({ status, loading }: StatusIndicatorProps) {
  if (!status || loading) {
    return <StatusIndicatorSkeleton />;
  }

  const isRunning = status.status === 'running' && (!status.last_error || Boolean(status.http_proxy || status.socks5_proxy));

  return (
    <div className="card space-y-3">
      {/* Server info */}
      <div className="flex items-center justify-between">
        <span className="text-sm text-bifrost-text-muted">{t("Server")}</span>
        <span className="text-sm font-medium text-bifrost-text truncate max-w-[180px]">
          {status.server_address || t(status.last_error ? "Unknown" : "Direct connections")}
        </span>
      </div>

      {/* Proxy addresses */}
      {isRunning && status.http_proxy && (
          <div className="flex items-center justify-between">
            <span className="text-sm text-bifrost-text-muted">{t("HTTP Proxy")}</span>
            <span className="text-sm font-mono text-bifrost-text">{status.http_proxy}</span>
          </div>
      )}
      {isRunning && status.socks5_proxy && (
          <div className="flex items-center justify-between">
            <span className="text-sm text-bifrost-text-muted">{t("SOCKS5 Proxy")}</span>
            <span className="text-sm font-mono text-bifrost-text">{status.socks5_proxy}</span>
          </div>
      )}

      {/* VPN Status */}
      <div className="flex items-center justify-between">
        <span className="text-sm text-bifrost-text-muted">{t("VPN Mode")}</span>
        <span className={`text-sm font-medium ${status.vpn_enabled ? 'text-bifrost-success' : 'text-bifrost-text-muted'}`}>
          {status.vpn_enabled ? t("Enabled") : t("Disabled")}
        </span>
      </div>

      {/* Data transfer */}
      {isRunning && (
        <div className="pt-2 border-t border-bifrost-border">
          <div className="flex items-center justify-between text-xs">
            <div className="flex items-center gap-1">
              <svg className="w-3 h-3 text-bifrost-success" fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden="true">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M7 11l5-5m0 0l5 5m-5-5v12" />
              </svg>
              <span className="text-bifrost-text-muted"><span className="sr-only">{t("Sent")} </span>{formatBytes(status.bytes_sent)}</span>
            </div>
            <div className="flex items-center gap-1">
              <svg className="w-3 h-3 text-bifrost-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden="true">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M17 13l-5 5m0 0l-5-5m5 5V6" />
              </svg>
              <span className="text-bifrost-text-muted"><span className="sr-only">{t("Received")} </span>{formatBytes(status.bytes_received)}</span>
            </div>
            <div className="flex items-center gap-1">
              <svg className="w-3 h-3 text-bifrost-warning" fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden="true">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M13 10V3L4 14h7v7l9-11h-7z" />
              </svg>
              <span className="text-bifrost-text-muted">{t("{count} active", { count: status.active_connections })}</span>
            </div>
          </div>
        </div>
      )}

      {/* Error message */}
      {status.last_error && (
        <div className="pt-2 border-t border-bifrost-border">
          <p className="break-words text-xs text-bifrost-error" title={status.last_error}>
            {status.last_error}
          </p>
        </div>
      )}
    </div>
  );
}

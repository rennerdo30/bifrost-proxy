import { t } from '../i18n';
import { useId, useState, useRef } from 'react';
import { ServerInfo } from '../hooks/useClient';
import { getStatusColor, getStatusLabel } from '../utils/status';

interface ServerSelectorProps {
  servers: ServerInfo[];
  currentServer: string;
  onSelect: (name: string) => void;
  disabled?: boolean;
  onAddServer?: () => void;
  switching?: boolean;
}

function SpinnerIcon({ className }: { className?: string }) {
  return (
    <svg
      className={`animate-spin ${className || 'w-4 h-4'}`}
      fill="none"
      viewBox="0 0 24 24"
      aria-hidden="true"
    >
      <circle
        className="opacity-25"
        cx="12"
        cy="12"
        r="10"
        stroke="currentColor"
        strokeWidth="4"
      />
      <path
        className="opacity-75"
        fill="currentColor"
        d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"
      />
    </svg>
  );
}

export function ServerSelector({ servers, currentServer, onSelect, disabled, onAddServer, switching }: ServerSelectorProps) {
  const [isOpen, setIsOpen] = useState(false);
  const listId = useId();
  const triggerRef = useRef<HTMLButtonElement>(null);
  const showList = isOpen && !disabled;
  const closeAndFocusTrigger = () => {
    setIsOpen(false);
    triggerRef.current?.focus();
  };

  // Handle empty server list before accessing array elements
  if (!servers || servers.length === 0) {
    return (
      <div className="card text-center py-4">
        <p className="text-sm text-bifrost-text-muted mb-3">{t("No servers configured")}</p>
        {onAddServer && (
          <button
            onClick={onAddServer}
            disabled={disabled}
            className="px-4 py-2 bg-bifrost-accent text-white rounded-lg hover:bg-bifrost-accent/80 transition-colors text-sm font-medium"
            aria-label={t("Add server")}
          >
            {t("Add server")}
          </button>
        )}
      </div>
    );
  }

  // Handle edge case where selected server was removed - fall back to first available server
  const selectedServer = servers.find(s => s.name === currentServer) || servers[0];

  return (
    <div
      className="relative"
      onBlur={event => {
        if (!event.currentTarget.contains(event.relatedTarget)) setIsOpen(false);
      }}
      onKeyDown={event => {
        if (showList && event.key === 'Escape') {
          event.preventDefault();
          closeAndFocusTrigger();
        }
      }}
    >
      <button
        onClick={() => !disabled && setIsOpen(!isOpen)}
        disabled={disabled}
        className={`w-full card flex items-center justify-between transition-colors ${
          disabled ? 'opacity-50 cursor-not-allowed' : 'hover:border-bifrost-accent cursor-pointer'
        }`}
        ref={triggerRef}
        aria-controls={listId}
        aria-expanded={showList}
        aria-label={t("Select server, current: {name}", { name: selectedServer?.name || t("None") })}
      >
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5">
            <span className={`w-2 h-2 rounded-full ${getStatusColor(selectedServer?.status || 'unknown')}`} aria-hidden="true" />
            <span className="text-[10px] text-bifrost-text-muted uppercase">
              {getStatusLabel(selectedServer?.status || 'unknown')}
            </span>
          </div>
          <div className="text-left">
            <p className="text-sm font-medium text-bifrost-text">{selectedServer?.name || t("Select server")}</p>
            <p className="text-xs text-bifrost-text-muted">{selectedServer?.address}</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {switching ? (
            <>
              <SpinnerIcon className="w-4 h-4 text-bifrost-accent" />
              <span className="text-xs text-bifrost-accent">{t("Switching…")}</span>
            </>
          ) : (
            <>
              {selectedServer?.latency_ms && (
                <span className="text-xs text-bifrost-text-muted">{selectedServer.latency_ms}ms</span>
              )}
              <svg className={`w-4 h-4 text-bifrost-text-muted transition-transform ${showList ? 'rotate-180' : ''}`} fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden="true">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M19 9l-7 7-7-7" />
              </svg>
            </>
          )}
        </div>
      </button>

      {/* Dropdown */}
      {showList && (
        <>
          {/* Backdrop */}
          <div
            className="fixed inset-0 z-10"
            onClick={() => setIsOpen(false)}
            aria-hidden="true"
          />

          {/* Menu */}
          <div
            className="absolute z-20 w-full mt-2 bg-bifrost-card border border-bifrost-border rounded-xl shadow-xl max-h-64 overflow-y-auto"
            id={listId}
            role="group"
            aria-label={t("Server list")}
          >
            {servers.map((server) => (
              <button
                key={server.name}
                onClick={() => {
                  closeAndFocusTrigger();
                  onSelect(server.name);
                }}
                className={`w-full px-4 py-3 flex items-center justify-between transition-colors ${
                  server.name === currentServer
                    ? 'bg-bifrost-accent/10 border-l-2 border-bifrost-accent'
                    : 'hover:bg-bifrost-border/50'
                } cursor-pointer`}
                aria-pressed={server.name === currentServer}
              >
                <div className="flex items-center gap-3">
                  <div className="flex items-center gap-1.5 min-w-[60px]">
                    <span className={`w-2 h-2 rounded-full ${getStatusColor(server.status)}`} aria-hidden="true" />
                    <span className="text-[10px] text-bifrost-text-muted uppercase">
                      {getStatusLabel(server.status)}
                    </span>
                  </div>
                  <div className="text-left">
                    <p className="text-sm font-medium text-bifrost-text">{server.name}</p>
                    <p className="text-xs text-bifrost-text-muted">{server.address}</p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {server.latency_ms && (
                    <span className="text-xs text-bifrost-text-muted">{server.latency_ms}ms</span>
                  )}
                  {server.is_default && (
                    <span className="text-xs px-1.5 py-0.5 bg-bifrost-accent/20 text-bifrost-accent rounded">
                      {t("Default")}
                    </span>
                  )}
                  {server.name === currentServer && (
                    <svg className="w-4 h-4 text-bifrost-success" fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden="true">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M5 13l4 4L19 7" />
                    </svg>
                  )}
                </div>
              </button>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

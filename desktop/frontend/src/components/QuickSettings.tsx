import { t } from '../i18n';
import { useId, useState } from 'react';
import { QuickSettings as QuickSettingsType, ProxySettings } from '../hooks/useClient';
import { validateServerAddress } from '../utils/status';

interface QuickSettingsProps {
  settings: QuickSettingsType | null;
  proxySettings: ProxySettings | null;
  serviceStopped: boolean;
  onUpdate: (settings: Partial<QuickSettingsType>) => void;
  onUpdateProxy: (settings: Partial<ProxySettings>) => Promise<boolean>;
  onRestart: () => void;
  vpnEnabled: boolean;
  onToggleVPN: (enabled: boolean) => void;
  restarting: boolean;
  vpnToggling?: boolean;
}

interface ToggleSwitchProps {
  enabled: boolean;
  onChange: (enabled: boolean) => void;
  label: string;
  description?: string;
  loading?: boolean;
  disabled?: boolean;
}

function ToggleSwitch({ enabled, onChange, label, description, loading, disabled }: ToggleSwitchProps) {
  const isDisabled = loading || disabled;

  return (
    <div className="flex items-center justify-between py-2">
      <div className="flex items-center gap-2">
        <div>
          <p className="text-sm font-medium text-bifrost-text">{label}</p>
          {description && (
            <p className="text-xs text-bifrost-text-muted">{description}</p>
          )}
        </div>
        {loading && (
          <svg
            className="animate-spin w-3.5 h-3.5 text-bifrost-accent"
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
        )}
      </div>
      <button
        onClick={() => !isDisabled && onChange(!enabled)}
        disabled={isDisabled}
        className={`toggle ${enabled ? 'bg-bifrost-accent' : 'bg-bifrost-border'} ${isDisabled ? 'opacity-50 cursor-not-allowed' : ''}`}
        role="switch"
        aria-checked={enabled}
        aria-label={label}
        aria-busy={loading}
      >
        <span
          className={`toggle-dot ${enabled ? 'translate-x-5' : 'translate-x-1'}`}
          aria-hidden="true"
        />
      </button>
    </div>
  );
}

interface CollapsibleSectionProps {
  title: string;
  defaultOpen?: boolean;
  restartRequired?: boolean;
  children: React.ReactNode;
}

function CollapsibleSection({ title, defaultOpen = false, restartRequired, children }: CollapsibleSectionProps) {
  const [isOpen, setIsOpen] = useState(defaultOpen);
  const sectionId = useId();

  return (
    <div className="border-t border-bifrost-border/50 pt-2 first:border-t-0 first:pt-0">
      <button
        onClick={() => setIsOpen(!isOpen)}
        className="w-full flex items-center justify-between py-2 text-left"
        aria-expanded={isOpen}
        aria-controls={sectionId}
      >
        <div className="flex items-center gap-2">
          <span className="text-sm font-medium text-bifrost-text">{title}</span>
          {restartRequired && (
            <span className="px-1.5 py-0.5 text-[10px] font-medium bg-bifrost-warning/20 text-bifrost-warning rounded">
              {t("Restart required")}
            </span>
          )}
        </div>
        <svg
          className={`w-4 h-4 text-bifrost-text-muted transition-transform ${isOpen ? 'rotate-180' : ''}`}
          fill="none"
          viewBox="0 0 24 24"
          stroke="currentColor"
          aria-hidden="true"
        >
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
        </svg>
      </button>
      {isOpen && <div id={sectionId} className="pb-2">{children}</div>}
    </div>
  );
}

export function QuickSettings({
  settings,
  proxySettings,
  serviceStopped,
  onUpdate,
  onUpdateProxy,
  onRestart,
  vpnEnabled,
  onToggleVPN,
  restarting,
  vpnToggling,
}: QuickSettingsProps) {
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [portError, setPortError] = useState<string | null>(null);
  const [localProxy, setLocalProxy] = useState<Partial<ProxySettings>>({});
  const [addressError, setAddressError] = useState<string | null>(null);

  // Show loading skeleton when settings haven't loaded yet
  if (!settings) {
    return (
      <div className="card space-y-1 animate-pulse">
        <div className="h-4 bg-bifrost-border rounded w-24 mb-3" />
        <div className="space-y-3">
          {[...Array(4)].map((_, i) => (
            <div key={i} className="flex items-center justify-between py-2">
              <div className="space-y-1">
                <div className="h-3 bg-bifrost-border rounded w-20" />
                <div className="h-2 bg-bifrost-border rounded w-32" />
              </div>
              <div className="h-6 w-10 bg-bifrost-border rounded-full" />
            </div>
          ))}
        </div>
      </div>
    );
  }

  const handleProxyChange = (field: keyof ProxySettings, value: string | number) => {
    setLocalProxy(prev => ({ ...prev, [field]: value }));
    setSaved(false);
    setPortError(null);
    // Clear address error when user starts typing
    if (field === 'server_address') {
      setAddressError(null);
    }
  };

  const currentProxy = { ...proxySettings, ...localProxy };
  const pendingProxyChanges = Object.keys(localProxy).length > 0;
  const inputsDisabled = !proxySettings || saving || restarting || serviceStopped;
  const portsReadOnly = proxySettings?.ports_read_only === true;

  const saveProxySettings = async () => {
    if (inputsDisabled || !pendingProxyChanges) return;
    const changes = { ...localProxy };
    if (changes.server_address !== undefined) {
      changes.server_address = changes.server_address.trim();
      const error = changes.server_address ? validateServerAddress(changes.server_address) : null;
      if (error) {
        setAddressError(error);
        return;
      }
    }
    if (changes.http_proxy_port !== undefined || changes.socks5_proxy_port !== undefined) {
      const ports = [changes.http_proxy_port, changes.socks5_proxy_port];
      if (ports.some(port => port !== undefined && (!Number.isInteger(port) || port < 1 || port > 65535))) {
        setPortError(t("Enter a port from 1 to 65535."));
        return;
      }
      if (currentProxy.http_proxy_port && currentProxy.http_proxy_port === currentProxy.socks5_proxy_port) {
        setPortError(t("Use different ports for HTTP and SOCKS5."));
        return;
      }
    }
    setSaving(true);
    if (await onUpdateProxy(changes)) {
      setLocalProxy({});
      setSaved(true);
    }
    setSaving(false);
  };

  return (
    <div className="card space-y-1">
      <h3 className="text-sm font-semibold text-bifrost-text mb-3">{t("Quick Settings")}</h3>

      <ToggleSwitch
        enabled={vpnEnabled}
        onChange={onToggleVPN}
        label={t("VPN Mode")}
        description={t("Route all traffic through VPN")}
        loading={vpnToggling}
        disabled={serviceStopped}
      />

      <ToggleSwitch
        enabled={settings.auto_connect}
        onChange={(enabled) => onUpdate({ auto_connect: enabled })}
        label={t("Auto-connect")}
        description={t("Connect on startup")}
      />

      <ToggleSwitch
        enabled={settings.start_minimized}
        onChange={(enabled) => onUpdate({ start_minimized: enabled })}
        label={t("Start minimized")}
        description={t("Open the window hidden on launch")}
      />

      {/* Bifrost Server Configuration */}
      <CollapsibleSection title={t("Bifrost Server")} defaultOpen={true} restartRequired>
        <div className="space-y-3 pt-2">
          <p className="text-xs text-bifrost-text-muted">
            {t("Leave the address blank to use direct connections.")}
          </p>

          {/* Server Address */}
          <div>
            <label htmlFor="server-address" className="block text-xs font-medium text-bifrost-text-muted mb-1">
              {t("Server Address")}
            </label>
            <input
              id="server-address"
              disabled={inputsDisabled}
              type="text"
              value={currentProxy?.server_address || ''}
              onChange={(e) => handleProxyChange('server_address', e.target.value)}
              placeholder="bifrost.example.com:8080"
              className={`w-full px-3 py-1.5 text-sm bg-bifrost-bg border rounded-md text-bifrost-text placeholder-bifrost-text-muted focus:outline-none focus:ring-1 focus:ring-bifrost-accent focus:border-bifrost-accent ${
                addressError ? 'border-bifrost-error' : 'border-bifrost-border'
              }`}
              aria-invalid={!!addressError}
              aria-describedby={addressError ? 'server-address-error' : undefined}
            />
            {addressError && (
              <p id="server-address-error" role="alert" className="text-xs text-bifrost-error mt-1">
                {addressError}
              </p>
            )}
          </div>

          {/* Protocol */}
          <div>
            <label htmlFor="server-protocol" className="block text-xs font-medium text-bifrost-text-muted mb-1">
              {t("Connection Protocol")}
            </label>
            <select
              id="server-protocol"
              disabled={inputsDisabled}
              value={currentProxy?.server_protocol || 'http'}
              onChange={(e) => handleProxyChange('server_protocol', e.target.value)}
              className="w-full px-3 py-1.5 text-sm bg-bifrost-bg border border-bifrost-border rounded-md text-bifrost-text focus:outline-none focus:ring-1 focus:ring-bifrost-accent focus:border-bifrost-accent"
            >
              <option value="http">HTTP</option>
              <option value="socks5">SOCKS5</option>
            </select>
          </div>
        </div>
      </CollapsibleSection>

      {/* Local Proxy Ports */}
      <CollapsibleSection title={t("Local Proxy Ports")} restartRequired>
        <div className="space-y-3 pt-2">
          <p className="text-xs text-bifrost-text-muted">
            {portsReadOnly
              ? t("Edit the client configuration file as an administrator to change service ports.")
              : t("Local ports that apps on this device connect to.")}
          </p>

          <div className="grid grid-cols-2 gap-2">
            <div>
              <label htmlFor="http-proxy-port" className="block text-xs font-medium text-bifrost-text-muted mb-1">
                {t("HTTP Port")}
              </label>
              <input
                id="http-proxy-port"
                disabled={inputsDisabled || portsReadOnly}
                aria-describedby={portError ? 'proxy-port-error' : undefined}
                type="number"
                value={currentProxy.http_proxy_port || ''}
                onChange={(e) => handleProxyChange('http_proxy_port', Number(e.target.value))}
                min={1}
                max={65535}
                className="w-full px-3 py-1.5 text-sm bg-bifrost-bg border border-bifrost-border rounded-md text-bifrost-text focus:outline-none focus:ring-1 focus:ring-bifrost-accent focus:border-bifrost-accent"
              />
            </div>
            <div>
              <label htmlFor="socks5-proxy-port" className="block text-xs font-medium text-bifrost-text-muted mb-1">
                {t("SOCKS5 Port")}
              </label>
              <input
                id="socks5-proxy-port"
                disabled={inputsDisabled || portsReadOnly}
                aria-describedby={portError ? 'proxy-port-error' : undefined}
                type="number"
                value={currentProxy.socks5_proxy_port || ''}
                onChange={(e) => handleProxyChange('socks5_proxy_port', Number(e.target.value))}
                min={1}
                max={65535}
                className="w-full px-3 py-1.5 text-sm bg-bifrost-bg border border-bifrost-border rounded-md text-bifrost-text focus:outline-none focus:ring-1 focus:ring-bifrost-accent focus:border-bifrost-accent"
              />
            </div>
          </div>

          {portError && <p id="proxy-port-error" className="text-xs text-bifrost-error" role="alert">{portError}</p>}
        </div>
      </CollapsibleSection>

      <div className="flex gap-2 pt-3">
        <button
          type="button"
          onClick={saveProxySettings}
          disabled={!pendingProxyChanges || inputsDisabled}
          className="flex-1 px-3 py-1.5 text-sm font-medium rounded-md bg-bifrost-accent text-white hover:bg-bifrost-accent/90 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          {saving ? t("Saving…") : t("Save proxy settings")}
        </button>
        <button
          type="button"
          onClick={onRestart}
          disabled={restarting || saving || pendingProxyChanges || serviceStopped}
          className="flex-1 px-3 py-1.5 text-sm font-medium bg-bifrost-warning/20 text-bifrost-warning rounded-md hover:bg-bifrost-warning/30 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
        >
          {restarting ? t("Restarting…") : t("Restart client")}
        </button>
      </div>
      {saved && <p className="pt-1 text-xs text-bifrost-success" role="status">{t("Proxy settings saved.")}</p>}
    </div>
  );
}

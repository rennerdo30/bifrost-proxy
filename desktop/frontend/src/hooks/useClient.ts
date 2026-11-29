import { t } from '../i18n';
import { useState, useEffect, useCallback } from 'react';
import { Call } from '@wailsio/runtime';

export interface StatusResponse {
  status: string;
  version: string;
  server_connected: boolean;
  server_address: string;
  http_proxy: string;
  socks5_proxy: string;
  vpn_enabled: boolean;
  vpn_status: string;
  debug_entries: number;
  uptime: string;
  bytes_sent: number;
  bytes_received: number;
  active_connections: number;
  last_error?: string;
  timestamp: string;
}

export interface ServerInfo {
  name: string;
  address: string;
  protocol: string;
  username?: string;
  password?: string;
  is_default: boolean;
  latency_ms?: number;
  status: string;
}

export interface ServerConfig {
  name: string;
  address: string;
  protocol: string;
  username?: string;
  password?: string;
  is_default?: boolean;
}

export interface QuickSettings {
  auto_connect: boolean;
  start_minimized: boolean;
  show_notifications: boolean;
  vpn_enabled: boolean;
  current_server: string;
}

export interface ProxySettings {
  server_address: string;
  server_protocol: string;
  http_proxy_port: number;
  socks5_proxy_port: number;
  ports_read_only: boolean;
}

/**
 * Connection state as the UI understands it.
 *
 * 'unreachable' is a running local client whose upstream server does not
 * answer. It is distinct from 'disconnected' (client stopped) because the
 * available action differs: a running client can only be disconnected —
 * deriving the button from reachability alone made it offer "Connect" while
 * Connect was a no-op on the already-running client.
 */
/**
 * How the GUI runs the client: 'embedded' runs it inside the app, 'service'
 * controls the installed Bifrost client service (Connect/Disconnect start and
 * stop the service).
 */
export type ClientMode = 'embedded' | 'service';

export type ConnectionStatus = 'connected' | 'connecting' | 'disconnected' | 'direct' | 'unreachable' | 'error' | 'offline';

// Running inside the Wails webview (WebView2 on Windows, WKWebView on macOS,
// WebKitGTK on Linux) rather than in a plain browser during frontend dev.
interface WebviewHost {
  chrome?: { webview?: unknown };
  webkit?: { messageHandlers?: unknown };
}
const isWails = () => {
  if (typeof window === 'undefined') return false;
  const host = window as unknown as WebviewHost;
  return host.chrome?.webview !== undefined || host.webkit?.messageHandlers !== undefined;
};

// Mock API for development in browser
const mockAPI = {
  Connect: async () => { if (import.meta.env.DEV) console.log('Mock: Connect'); },
  Disconnect: async () => { if (import.meta.env.DEV) console.log('Mock: Disconnect'); },
  GetStatus: async (): Promise<StatusResponse> => ({
    status: 'running',
    version: '1.0.0-dev',
    server_connected: false,
    server_address: 'demo.bifrost.io:8080',
    http_proxy: '127.0.0.1:3128',
    socks5_proxy: '127.0.0.1:1081',
    vpn_enabled: false,
    vpn_status: 'disabled',
    debug_entries: 42,
    uptime: '00:15:30',
    bytes_sent: 1024 * 1024 * 5,
    bytes_received: 1024 * 1024 * 25,
    active_connections: 3,
    timestamp: new Date().toISOString(),
  }),
  GetServers: async (): Promise<ServerInfo[]> => [
    { name: 'Primary', address: 'us1.bifrost.io:8080', protocol: 'http', is_default: true, latency_ms: 45, status: 'connected' },
    { name: 'Europe', address: 'eu1.bifrost.io:8080', protocol: 'http', is_default: false, latency_ms: 120, status: 'available' },
    { name: 'Asia', address: 'asia1.bifrost.io:8080', protocol: 'socks5', is_default: false, latency_ms: 200, status: 'available' },
  ],
  SelectServer: async (name: string) => { if (import.meta.env.DEV) console.log('Mock: SelectServer', name); },
  AddServer: async (server: ServerConfig) => { if (import.meta.env.DEV) console.log('Mock: AddServer', server); },
  UpdateServer: async (originalName: string, server: ServerConfig) => { if (import.meta.env.DEV) console.log('Mock: UpdateServer', originalName, server); },
  DeleteServer: async (name: string) => { if (import.meta.env.DEV) console.log('Mock: DeleteServer', name); },
  SetDefaultServer: async (name: string) => { if (import.meta.env.DEV) console.log('Mock: SetDefaultServer', name); },
  GetQuickSettings: async (): Promise<QuickSettings> => ({
    auto_connect: true,
    start_minimized: false,
    show_notifications: true,
    vpn_enabled: false,
    current_server: 'Primary',
  }),
  UpdateQuickSettings: async (settings: QuickSettings) => { if (import.meta.env.DEV) console.log('Mock: UpdateQuickSettings', settings); },
  GetProxySettings: async (): Promise<ProxySettings> => ({
    server_address: 'demo.bifrost.io:8080',
    server_protocol: 'http',
    http_proxy_port: 3128,
    ports_read_only: false,
    socks5_proxy_port: 1081,
  }),
  UpdateProxySettings: async (settings: ProxySettings) => { if (import.meta.env.DEV) console.log('Mock: UpdateProxySettings', settings); },
  RestartClient: async () => { if (import.meta.env.DEV) console.log('Mock: RestartClient'); },
  EnableVPN: async () => { if (import.meta.env.DEV) console.log('Mock: EnableVPN'); },
  DisableVPN: async () => { if (import.meta.env.DEV) console.log('Mock: DisableVPN'); },
  OpenWebDashboard: async () => { window.open('http://127.0.0.1:3129', '_blank'); },
  Quit: async () => { if (import.meta.env.DEV) console.log('Mock: Quit'); },
  IsConnected: async () => false,
  GetMode: async (): Promise<ClientMode> => 'embedded',
};

type AppAPI = typeof mockAPI;

// Fully qualified Go type the methods are bound on: package main, type App.
const BOUND_TYPE = 'main.App';

// Calls the Go App methods by name through the Wails v3 runtime. The mock API
// above is the single source of the method signatures.
const wailsAPI = new Proxy({} as AppAPI, {
  get: (_target, method: string) =>
    (...args: unknown[]) => Call.ByName(`${BOUND_TYPE}.${method}`, ...args),
});

// Get the API (real or mock)
const getAPI = (): AppAPI => isWails() ? wailsAPI : mockAPI;

export function useClient() {
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [servers, setServers] = useState<ServerInfo[]>([]);
  const [settings, setSettings] = useState<QuickSettings | null>(null);
  const [proxySettings, setProxySettings] = useState<ProxySettings | null>(null);
  const [connectionStatus, setConnectionStatus] = useState<ConnectionStatus>('offline');
  const [error, setError] = useState<string | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const [vpnToggling, setVpnToggling] = useState(false);
  const [serverSwitching, setServerSwitching] = useState(false);
  const [mode, setMode] = useState<ClientMode>('embedded');

  const api = getAPI();

  // The mode is fixed for the app's lifetime; read it once.
  useEffect(() => {
    api.GetMode()
      .then((m) => setMode(m === 'service' ? 'service' : 'embedded'))
      .catch(() => setMode('embedded'));
  }, [api]);

  // Fetch status
  const refreshStatus = useCallback(async () => {
    try {
      const newStatus = await api.GetStatus();
      setStatus(newStatus);
      setStatusError(null);

      // The button state follows the LOCAL client lifecycle; upstream
      // reachability refines a running client's state but never turns it
      // back into "disconnected" — a running client's action is Disconnect.
      if (newStatus.status === 'error') {
        setConnectionStatus('error');
      } else if (newStatus.status === 'stopped' || newStatus.status === 'not_initialized') {
        setConnectionStatus(newStatus.last_error ? 'error' : 'disconnected');
      } else if (newStatus.server_connected) {
        setConnectionStatus('connected');
      } else if (!newStatus.server_address && !newStatus.last_error) {
        setConnectionStatus('direct');
      } else {
        setConnectionStatus('unreachable');
      }
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : t("Failed to get status"));
      setConnectionStatus('offline');
    }
  }, [api]);

  // Fetch servers
  const refreshServers = useCallback(async () => {
    try {
      const serverList = await api.GetServers();
      setServers(serverList);
    } catch (err) {
      if (import.meta.env.DEV) console.error('Failed to get servers:', err);
      setError(err instanceof Error ? err.message : t("Failed to load servers"));
    }
  }, [api]);

  // Fetch settings
  const refreshSettings = useCallback(async () => {
    try {
      const quickSettings = await api.GetQuickSettings();
      setSettings(quickSettings);
    } catch (err) {
      if (import.meta.env.DEV) console.error('Failed to get settings:', err);
      setError(err instanceof Error ? err.message : t("Failed to load settings"));
    }
  }, [api]);

  // Fetch proxy settings
  const refreshProxySettings = useCallback(async () => {
    try {
      const proxy = await api.GetProxySettings();
      setProxySettings(proxy);
    } catch (err) {
      if (import.meta.env.DEV) console.error('Failed to get proxy settings:', err);
      setError(err instanceof Error ? err.message : t("Failed to load proxy settings"));
    }
  }, [api]);

  // Connect to server
  const connect = useCallback(async () => {
    setLoading(true);
    setConnectionStatus('connecting');
    setError(null); // Clear previous error on new operation
    try {
      await api.Connect();
      await refreshStatus();
      await refreshProxySettings();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Connection failed"));
      setConnectionStatus('error');
    } finally {
      setLoading(false);
    }
  }, [api, refreshStatus, refreshProxySettings]);

  // Disconnect from server
  const disconnect = useCallback(async () => {
    setLoading(true);
    setError(null); // Clear previous error on new operation
    try {
      await api.Disconnect();
      await refreshStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Disconnect failed"));
    } finally {
      setLoading(false);
    }
  }, [api, refreshStatus]);

  // Select server
  const selectServer = useCallback(async (name: string) => {
    setError(null); // Clear previous error on new operation
    setServerSwitching(true);
    try {
      await api.SelectServer(name);
      await refreshServers();
      await refreshSettings();
      await refreshProxySettings();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Server selection failed"));
    } finally {
      setServerSwitching(false);
    }
  }, [api, refreshServers, refreshSettings, refreshProxySettings]);

  // Add server
  const addServer = useCallback(async (server: ServerConfig) => {
    setError(null);
    try {
      await api.AddServer(server);
      await refreshServers();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Failed to add server"));
      throw err;
    }
  }, [api, refreshServers]);

  // Update server
  const updateServer = useCallback(async (originalName: string, server: ServerConfig) => {
    setError(null);
    try {
      await api.UpdateServer(originalName, server);
      await refreshServers();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Failed to update server"));
      throw err;
    }
  }, [api, refreshServers]);

  // Delete server
  const deleteServer = useCallback(async (name: string) => {
    setError(null);
    try {
      await api.DeleteServer(name);
      await refreshServers();
      await refreshSettings();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Failed to delete server"));
      throw err;
    }
  }, [api, refreshServers, refreshSettings]);

  // Set default server
  const setDefaultServer = useCallback(async (name: string) => {
    setError(null);
    try {
      await api.SetDefaultServer(name);
      await refreshServers();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Failed to set default server"));
    }
  }, [api, refreshServers]);

  // Update settings
  const updateSettings = useCallback(async (newSettings: Partial<QuickSettings>) => {
    if (!settings) return;
    setError(null); // Clear previous error on new operation
    const updated = { ...settings, ...newSettings };
    try {
      await api.UpdateQuickSettings(updated);
      setSettings(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Settings update failed"));
    }
  }, [api, settings]);

  // Update proxy settings
  const updateProxySettings = useCallback(async (newSettings: Partial<ProxySettings>) => {
    if (!proxySettings) return false;
    setError(null); // Clear previous error on new operation
    const updated = { ...proxySettings, ...newSettings };
    try {
      await api.UpdateProxySettings(updated);
      setProxySettings(updated);
      return true;
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Proxy settings update failed"));
      return false;
    }
  }, [api, proxySettings]);

  // Restart client
  const restartClient = useCallback(async () => {
    setRestarting(true);
    setError(null); // Clear previous error on new operation
    try {
      await api.RestartClient();
      // Wait a moment for the client to restart
      await new Promise(resolve => setTimeout(resolve, 1000));
      await refreshStatus();
      await refreshProxySettings();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Client restart failed"));
    } finally {
      setRestarting(false);
    }
  }, [api, refreshStatus, refreshProxySettings]);

  // Toggle VPN
  const toggleVPN = useCallback(async (enabled: boolean) => {
    setError(null); // Clear previous error on new operation
    setVpnToggling(true);
    try {
      if (enabled) {
        await api.EnableVPN();
      } else {
        await api.DisableVPN();
      }
      await refreshStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("VPN toggle failed"));
    } finally {
      setVpnToggling(false);
    }
  }, [api, refreshStatus]);

  // Open web dashboard
  const openDashboard = useCallback(async () => {
    try {
      await api.OpenWebDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Failed to open dashboard"));
    }
  }, [api]);

  // Quit application
  const quit = useCallback(async () => {
    try {
      await api.Quit();
    } catch (err) {
      if (import.meta.env.DEV) console.error('Failed to quit:', err);
    }
  }, [api]);

  // Initial data fetch
  useEffect(() => {
    refreshStatus();
    refreshServers();
    refreshSettings();
    refreshProxySettings();
  }, [refreshStatus, refreshServers, refreshSettings, refreshProxySettings]);

  // Poll status periodically
  useEffect(() => {
    const interval = setInterval(refreshStatus, 5000);
    return () => clearInterval(interval);
  }, [refreshStatus]);

  return {
    status,
    servers,
    settings,
    proxySettings,
    connectionStatus,
    error: error ?? statusError,
    loading,
    restarting,
    vpnToggling,
    serverSwitching,
    mode,
    connect,
    disconnect,
    selectServer,
    addServer,
    updateServer,
    deleteServer,
    setDefaultServer,
    updateSettings,
    updateProxySettings,
    restartClient,
    toggleVPN,
    openDashboard,
    quit,
    refreshStatus,
    refreshServers,
    clearError: () => { setError(null); setStatusError(null); },
  };
}

// Format bytes to human readable
export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

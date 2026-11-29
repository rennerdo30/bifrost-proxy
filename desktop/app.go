// Package main contains the Wails application bindings for Bifrost Quick Access.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/rennerdo30/bifrost-proxy/internal/client"
	"github.com/rennerdo30/bifrost-proxy/internal/config"
	"github.com/rennerdo30/bifrost-proxy/internal/version"
	"github.com/rennerdo30/bifrost-proxy/internal/vpn"
)

// serverProbeTimeout bounds the reachability probe GetStatus performs against
// the configured Bifrost server. The frontend polls GetStatus, so the probe has
// to fail fast rather than inherit the client's much longer dial timeout.
const serverProbeTimeout = 2 * time.Second

// shutdownTimeout bounds how long stopping the embedded client may take when
// the app exits.
const shutdownTimeout = 30 * time.Second

// defaultAPIListen is the client API address the GUI uses when the config does
// not set one. The API also serves the web dashboard.
const defaultAPIListen = "127.0.0.1:7383"

// maxPort is the highest valid TCP port.
const maxPort = 65535

// App struct holds the application state and provides methods
// that are exposed to the frontend via Wails bindings.
type App struct {
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.RWMutex
	preferences *Preferences
	startTime   time.Time

	// Embedded client
	client     *client.Client
	clientCfg  *config.ClientConfig
	configPath string

	// Service mode: when the client runs as an installed OS service, the GUI
	// drives that service instead of embedding a client. remote is non-nil
	// exactly in service mode.
	svc    serviceController
	remote *remoteClient

	// Wails handles, set by attach before the app runs. Nil in unit tests.
	wailsApp *application.App
	window   *application.WebviewWindow
	tray     *trayController
}

// StatusResponse represents the client status from the API.
type StatusResponse struct {
	Status          string    `json:"status"`
	Version         string    `json:"version"`
	ServerConnected bool      `json:"server_connected"`
	ServerAddress   string    `json:"server_address"`
	HTTPProxy       string    `json:"http_proxy"`
	SOCKS5Proxy     string    `json:"socks5_proxy"`
	VPNEnabled      bool      `json:"vpn_enabled"`
	VPNStatus       string    `json:"vpn_status"`
	DebugEntries    int       `json:"debug_entries"`
	Uptime          string    `json:"uptime"`
	BytesSent       int64     `json:"bytes_sent"`
	BytesReceived   int64     `json:"bytes_received"`
	ActiveConns     int       `json:"active_connections"`
	LastError       string    `json:"last_error,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
}

// ServerInfo represents a configured server.
type ServerInfo struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	Protocol  string `json:"protocol"`
	Username  string `json:"username,omitempty"`
	Password  string `json:"password,omitempty"`
	IsDefault bool   `json:"is_default"`
	Latency   int    `json:"latency_ms,omitempty"`
	Status    string `json:"status"`
}

// ServerConfig represents server configuration for add/edit operations.
type ServerConfig struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	Protocol  string `json:"protocol"`
	Username  string `json:"username,omitempty"`
	Password  string `json:"password,omitempty"`
	IsDefault bool   `json:"is_default,omitempty"`
}

// Preferences stores user preferences for the quick access GUI.
type Preferences struct {
	AutoConnect       bool   `json:"auto_connect"`
	StartMinimized    bool   `json:"start_minimized"`
	ShowNotifications bool   `json:"show_notifications"`
	DefaultServer     string `json:"default_server"`
	WindowX           int    `json:"window_x"`
	WindowY           int    `json:"window_y"`
}

// QuickSettings represents settings accessible from the quick GUI.
type QuickSettings struct {
	AutoConnect       bool   `json:"auto_connect"`
	StartMinimized    bool   `json:"start_minimized"`
	ShowNotifications bool   `json:"show_notifications"`
	VPNEnabled        bool   `json:"vpn_enabled"`
	CurrentServer     string `json:"current_server"`
}

// ProxySettings represents configurable proxy settings for the desktop app.
type ProxySettings struct {
	ServerAddress   string `json:"server_address"`
	ServerProtocol  string `json:"server_protocol"`
	HTTPProxyPort   int    `json:"http_proxy_port"`
	SOCKS5ProxyPort int    `json:"socks5_proxy_port"`
	PortsReadOnly   bool   `json:"ports_read_only"`
}

// NewApp creates a new App instance.
func NewApp() *App {
	return &App{
		preferences: &Preferences{
			// AutoConnect defaults to true: the app always started the client
			// at launch before the preference was honored, so the default
			// preserves that behavior for existing users.
			AutoConnect:       true,
			StartMinimized:    false,
			ShowNotifications: true,
		},
		startTime: time.Now(),
	}
}

// attach stores the Wails application and main window so bound methods can
// show the window or quit the app.
func (a *App) attach(app *application.App, window *application.WebviewWindow) {
	a.wailsApp = app
	a.window = window
}

// ServiceStartup is called by Wails when the application starts.
func (a *App) ServiceStartup(ctx context.Context, _ application.ServiceOptions) error { //nolint:unparam // signature fixed by the Wails service interface
	a.startup(ctx)
	return nil
}

// ServiceShutdown is called by Wails when the application exits.
func (a *App) ServiceShutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	a.shutdown(ctx)
	return nil
}

// startup loads preferences and starts (or prepares) the embedded client.
func (a *App) startup(ctx context.Context) {
	a.ctx, a.cancel = context.WithCancel(ctx)
	a.loadPreferences()

	slog.Info("bifrost quick access starting")

	// Load and start the embedded client. AutoConnect was persisted by the
	// settings toggle and never read; it now controls whether the client is
	// started at launch (the default preference is true, matching the app's
	// previous unconditional behavior).
	if ctl := newServiceControllerFn(clientServiceName); ctl.Installed() {
		a.initServiceMode(ctl)
	} else if a.preferences.AutoConnect {
		if err := a.initClient(); err != nil {
			slog.Error("failed to initialize client", "error", err)
			// Continue anyway - user can configure via settings
		}
	} else {
		if err := a.initClientStopped(); err != nil {
			slog.Error("failed to initialize client", "error", err)
		}
		slog.Info("auto-connect disabled; client loaded but not started")
	}

	if a.tray != nil {
		go a.tray.run(a.ctx)
	}

	slog.Info("bifrost quick access started")
}

// shutdown is called when the app terminates.
func (a *App) shutdown(ctx context.Context) {
	a.savePreferences()

	// Stop the embedded client
	if a.client != nil {
		if err := a.client.Stop(ctx); err != nil {
			slog.Error("failed to stop client", "error", err)
		}
	}

	if a.cancel != nil {
		a.cancel()
	}

	slog.Info("bifrost quick access shutdown")
}

// showQuickAccess restores the main window from the tray (or from a second
// launch) and brings it to the front.
func (a *App) showQuickAccess() {
	if a.window == nil {
		return
	}
	a.window.UnMinimise()
	a.window.Show()
	a.window.Focus()
}

func (a *App) configureDesktopClient(c *client.Client) {
	c.SetConfigPath(a.configPath)
}

// newServiceControllerFn builds the service controller; replaced in tests.
var newServiceControllerFn = newServiceController

// serviceMode reports whether the GUI drives an installed client service.
func (a *App) serviceMode() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.remote != nil
}

// prepareClientConfig applies the settings the desktop app relies on to a
// loaded client config: the API must be on (it serves the web dashboard), and
// the client's own fyne tray stays off because the app draws its own tray
// through Wails. Two trays in one process would also fight over the macOS
// main thread.
func prepareClientConfig(cfg *config.ClientConfig) {
	cfg.API.Enabled = true
	if cfg.API.Listen == "" {
		cfg.API.Listen = defaultAPIListen
	}
	cfg.Tray.Enabled = false
}

// initClient initializes and starts the embedded proxy client.
func (a *App) initClient() error {
	// Find config file
	configPath := a.findConfigFile()
	if configPath == "" {
		// Create default config if none exists
		configPath = a.createDefaultConfig()
	}
	a.configPath = configPath
	slog.Info("using config file", "path", configPath)

	if configPath == "" {
		return fmt.Errorf("no config file found and could not create default")
	}

	// Load config
	cfg := config.DefaultClientConfig()
	if err := config.LoadAndValidate(configPath, &cfg); err != nil {
		slog.Warn("failed to load config file, using defaults", "error", err)
		cfg = config.DefaultClientConfig()
	}

	prepareClientConfig(&cfg)
	a.clientCfg = &cfg

	slog.Info("client config loaded",
		"api_enabled", cfg.API.Enabled,
		"api_listen", cfg.API.Listen,
		"http_proxy", cfg.Proxy.HTTP.Listen,
		"socks5_proxy", cfg.Proxy.SOCKS5.Listen,
	)

	// Create client
	c, err := client.New(a.clientCfg)
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}
	a.client = c

	// Configure persistence and make the tray's Quick Access item restore this
	// Wails window rather than opening the web dashboard.
	a.configureDesktopClient(c)

	// Start client
	if err := c.Start(a.ctx); err != nil {
		return fmt.Errorf("start client: %w", err)
	}

	slog.Info("embedded proxy client started",
		"http_proxy", a.clientCfg.Proxy.HTTP.Listen,
		"socks5_proxy", a.clientCfg.Proxy.SOCKS5.Listen,
		"api", a.clientCfg.API.Listen,
	)

	return nil
}

// initClientStopped builds the client without starting it, for launches with
// auto-connect disabled: the Connect button then performs the first Start.
func (a *App) initClientStopped() error {
	configPath := a.findConfigFile()
	if configPath == "" {
		configPath = a.createDefaultConfig()
	}
	a.configPath = configPath
	if configPath == "" {
		return fmt.Errorf("no config file found and could not create default")
	}

	cfg := config.DefaultClientConfig()
	if err := config.LoadAndValidate(configPath, &cfg); err != nil {
		slog.Warn("failed to load config file, using defaults", "error", err)
		cfg = config.DefaultClientConfig()
	}
	prepareClientConfig(&cfg)
	a.clientCfg = &cfg

	c, err := client.New(a.clientCfg)
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}
	a.client = c
	a.configureDesktopClient(c)
	return nil
}

// findConfigFile looks for a config file in standard locations.
func (a *App) findConfigFile() string {
	// Check common locations
	locations := []string{
		"client-config.yaml",
		"bifrost-client.yaml",
	}

	// Add user config dir
	if configDir, err := os.UserConfigDir(); err == nil {
		locations = append(locations,
			filepath.Join(configDir, "bifrost", "client-config.yaml"),
			filepath.Join(configDir, "bifrost", "config.yaml"),
		)
	}

	// Add home dir
	if homeDir, err := os.UserHomeDir(); err == nil {
		locations = append(locations,
			filepath.Join(homeDir, ".bifrost", "client-config.yaml"),
			filepath.Join(homeDir, ".config", "bifrost", "client-config.yaml"),
		)
	}

	for _, path := range locations {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}

	return ""
}

// createDefaultConfig creates a default config file.
func (a *App) createDefaultConfig() string {
	configDir, err := os.UserConfigDir()
	if err != nil {
		configDir = "."
	}

	bifrostDir := filepath.Join(configDir, "bifrost")
	if err := os.MkdirAll(bifrostDir, 0700); err != nil {
		slog.Warn("failed to create config dir", "error", err)
		return ""
	}

	configPath := filepath.Join(bifrostDir, "client-config.yaml")

	// Create default config
	defaultCfg := config.DefaultClientConfig()

	// Save it
	if err := config.Save(configPath, &defaultCfg); err != nil {
		slog.Warn("failed to save default config", "error", err)
		return ""
	}

	slog.Info("created default config", "path", configPath)
	return configPath
}

// Connect establishes connection to the Bifrost server.
func (a *App) Connect() error {
	if a.serviceMode() {
		return a.serviceConnect()
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.client == nil {
		return fmt.Errorf("client not initialized")
	}

	// The client automatically maintains server connection
	// Just verify it's running
	if !a.client.Running() {
		if err := a.client.Start(a.ctx); err != nil {
			return fmt.Errorf("failed to start client: %w", err)
		}
	}

	slog.Info("connected to server")
	return nil
}

// Disconnect disconnects from the Bifrost server.
func (a *App) Disconnect() error {
	if a.serviceMode() {
		return a.svc.Stop()
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.client == nil {
		return nil
	}

	if err := a.client.Stop(a.ctx); err != nil {
		return fmt.Errorf("failed to stop client: %w", err)
	}

	slog.Info("disconnected from server")
	return nil
}

// GetStatus returns the current connection status.
//
// The connected flag comes from a real reachability probe against the configured
// server, not from the presence of a configured address: the frontend turns this
// field straight into the big green "Connected" shield, so reporting it from
// configuration alone claimed a working tunnel that might not exist. The traffic
// figures come from the client's live counters for the same reason.
func (a *App) GetStatus() (*StatusResponse, error) {
	if a.serviceMode() {
		return a.serviceStatus(), nil
	}
	// Snapshot the shared state under the lock, then release it: the
	// reachability probe below performs a network dial and must not block
	// Connect/Disconnect or any other writer while it runs.
	a.mu.RLock()
	c := a.client
	ctx := a.ctx
	startTime := a.startTime
	var httpProxy, socks5Proxy, serverAddress string
	if a.clientCfg != nil {
		httpProxy = a.clientCfg.Proxy.HTTP.Listen
		socks5Proxy = a.clientCfg.Proxy.SOCKS5.Listen
		serverAddress = a.clientCfg.Server.Address
	}
	a.mu.RUnlock()

	status := &StatusResponse{
		Status:    "running",
		Version:   version.Short(),
		Timestamp: time.Now(),
		Uptime:    time.Since(startTime).Round(time.Second).String(),
	}

	if c == nil {
		status.Status = "not_initialized"
		status.LastError = "client not initialized"
		return status, nil
	}

	// The configured upstream is reported even while stopped, so the window
	// shows which server Connect will use instead of "not configured".
	status.ServerAddress = serverAddress
	if !c.Running() {
		status.Status = "stopped"
		return status, nil
	}

	// Get config info
	status.HTTPProxy = httpProxy
	status.SOCKS5Proxy = socks5Proxy

	// Probe the server for real reachability. An empty address cannot be
	// reachable, so skip the dial entirely in that case.
	if serverAddress != "" {
		if ctx == nil {
			ctx = context.Background()
		}
		probeCtx, cancel := context.WithTimeout(ctx, serverProbeTimeout)
		status.ServerConnected = c.ServerConnected(probeCtx)
		cancel()
	}

	// Get VPN status
	if vpnMgr := c.VPNManager(); vpnMgr != nil {
		vpnStatus := vpnMgr.Status()
		status.VPNEnabled = vpnStatus.Status == vpn.StatusConnected
		status.VPNStatus = string(vpnStatus.Status)
	} else {
		status.VPNStatus = "disabled"
	}

	// Get debug entries count
	entries := c.GetDebugEntries()
	status.DebugEntries = len(entries)

	// Traffic telemetry. These counters already existed on the client; the
	// dashboard rendered hardcoded zeros as live data until they were wired up.
	status.BytesSent = c.BytesSent()
	status.BytesReceived = c.BytesReceived()
	status.ActiveConns = c.ActiveConnections()

	return status, nil
}

// GetServers returns the list of configured servers.
func (a *App) GetServers() ([]ServerInfo, error) {
	// In service mode, refresh the list from the service and take the
	// selected server's reachability from its status.
	serviceMode := a.serviceMode()
	var serviceState *StatusResponse
	if serviceMode {
		a.mu.Lock()
		a.syncRemoteConfigLocked()
		a.mu.Unlock()
		serviceState = a.serviceStatus()
	}

	// Snapshot under the lock, probe outside it: the reachability dial below
	// must not block Connect/Disconnect or any other writer while it runs.
	a.mu.RLock()
	if a.clientCfg == nil {
		a.mu.RUnlock()
		return []ServerInfo{}, nil
	}
	activeAddress := a.clientCfg.Server.Address
	named := make([]config.NamedServer, len(a.clientCfg.Servers))
	copy(named, a.clientCfg.Servers)
	legacy := config.NamedServer{
		Name:      "Default Server",
		Address:   a.clientCfg.Server.Address,
		Protocol:  a.clientCfg.Server.Protocol,
		Username:  a.clientCfg.Server.Username,
		Password:  a.clientCfg.Server.Password,
		IsDefault: true,
	}
	c := a.client
	ctx := a.ctx
	a.mu.RUnlock()

	// The selected server's status is a real reachability probe, never "the
	// local client happens to be running" — that fabricated a Connected label
	// for an unreachable upstream. Only the selected entry is probed (one
	// bounded dial per call); the rest are reported as available.
	activeStatus := "available"
	if serviceMode {
		if serviceState.Status == "running" && activeAddress != "" {
			activeStatus = "disconnected"
			if serviceState.ServerConnected {
				activeStatus = "connected"
			}
		}
	} else if c != nil && c.Running() && activeAddress != "" {
		if ctx == nil {
			ctx = context.Background()
		}
		probeCtx, cancel := context.WithTimeout(ctx, serverProbeTimeout)
		if c.ServerConnected(probeCtx) {
			activeStatus = "connected"
		} else {
			activeStatus = "disconnected"
		}
		cancel()
	}

	servers := []ServerInfo{}

	// Return servers from the Servers slice
	if len(named) > 0 {
		for _, s := range named {
			status := "available"
			if s.Address == activeAddress {
				status = activeStatus
			}

			servers = append(servers, ServerInfo{
				Name:      s.Name,
				Address:   s.Address,
				Protocol:  s.Protocol,
				Username:  s.Username,
				Password:  s.Password,
				IsDefault: s.IsDefault,
				Status:    status,
			})
		}
	} else if legacy.Address != "" {
		// Backwards compatibility: if no named servers but Server is configured
		servers = append(servers, ServerInfo{
			Name:      legacy.Name,
			Address:   legacy.Address,
			Protocol:  legacy.Protocol,
			Username:  legacy.Username,
			Password:  legacy.Password,
			IsDefault: true,
			Status:    activeStatus,
		})
	}

	return servers, nil
}

// SelectServer selects a server to connect to. When the embedded client
// exists, selection goes through Client.SelectServer, which reconfigures the
// live upstream connection (the next dial really uses the new server) and
// persists the choice — mutating only the config used to leave every future
// dial on the old upstream while the UI displayed the new one.
func (a *App) SelectServer(serverName string) error {
	if a.serviceMode() {
		ctx, cancel := a.apiContext()
		defer cancel()
		if err := a.remote.SelectServer(ctx, serverName); err != nil {
			return fmt.Errorf("select server: %w", err)
		}
		a.mu.Lock()
		a.preferences.DefaultServer = serverName
		a.mu.Unlock()
		slog.Info("selected server", "server", serverName, "service_mode", true)
		return nil
	}
	a.mu.Lock()
	if a.clientCfg == nil {
		a.mu.Unlock()
		return fmt.Errorf("config not loaded")
	}
	c := a.client
	a.mu.Unlock()

	if c != nil {
		// The client shares a.clientCfg and a.configPath (see initClient), so
		// this updates the app's view, the live connection, and the file.
		if err := c.SelectServer(serverName); err != nil {
			return err
		}
		a.mu.Lock()
		a.preferences.DefaultServer = serverName
		a.mu.Unlock()
		slog.Info("selected server", "server", serverName)
		return nil
	}

	// No client yet: config-only selection, applied when the client starts.
	a.mu.Lock()
	defer a.mu.Unlock()

	var selectedServer *config.NamedServer
	for i := range a.clientCfg.Servers {
		if a.clientCfg.Servers[i].Name == serverName {
			selectedServer = &a.clientCfg.Servers[i]
			break
		}
	}

	if selectedServer == nil {
		// Check legacy Server field for backwards compatibility
		if a.clientCfg.Server.Address != "" && serverName == "Default Server" {
			// Already using the default server
			a.preferences.DefaultServer = serverName
			return nil
		}
		return fmt.Errorf("server not found: %s", serverName)
	}

	a.clientCfg.Server.Address = selectedServer.Address
	a.clientCfg.Server.Protocol = selectedServer.Protocol
	a.clientCfg.Server.Username = selectedServer.Username
	a.clientCfg.Server.Password = selectedServer.Password
	a.preferences.DefaultServer = serverName

	if err := a.persistConfigLocked(); err != nil {
		slog.Error("failed to save config after server selection", "error", err)
		return fmt.Errorf("failed to save config: %w", err)
	}

	slog.Info("selected server", "server", serverName, "address", selectedServer.Address)
	return nil
}

// AddServer adds a new server to the configuration.
func (a *App) AddServer(server *ServerConfig) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.syncRemoteConfigLocked()

	if a.clientCfg == nil {
		return fmt.Errorf("config not loaded")
	}

	if server.Name == "" {
		return fmt.Errorf("server name is required")
	}

	if server.Address == "" {
		return fmt.Errorf("server address is required")
	}
	if _, _, err := net.SplitHostPort(server.Address); err != nil {
		return fmt.Errorf("server address must be host:port (for example proxy.example.com:7080): %w", err)
	}

	// Check for duplicate names
	for _, s := range a.clientCfg.Servers {
		if s.Name == server.Name {
			return fmt.Errorf("server with name '%s' already exists", server.Name)
		}
	}

	// Set default protocol if not specified
	protocol := server.Protocol
	if protocol == "" {
		protocol = "http"
	}

	// If this is set as default, clear default flag from other servers
	if server.IsDefault {
		for i := range a.clientCfg.Servers {
			a.clientCfg.Servers[i].IsDefault = false
		}
	}

	// If this is the first server, make it the default
	if len(a.clientCfg.Servers) == 0 {
		server.IsDefault = true
	}

	newServer := config.NamedServer{
		Name:      server.Name,
		Address:   server.Address,
		Protocol:  protocol,
		Username:  server.Username,
		Password:  server.Password,
		IsDefault: server.IsDefault,
	}

	a.clientCfg.Servers = append(a.clientCfg.Servers, newServer)

	// If this is the default server, also set it as the active server
	if server.IsDefault {
		a.clientCfg.Server.Address = newServer.Address
		a.clientCfg.Server.Protocol = newServer.Protocol
		a.clientCfg.Server.Username = newServer.Username
		a.clientCfg.Server.Password = newServer.Password
		a.preferences.DefaultServer = server.Name
	}

	// Save config
	if err := a.persistConfigLocked(); err != nil {
		slog.Error("failed to save config after adding server", "error", err)
		return fmt.Errorf("failed to save config: %w", err)
	}

	slog.Info("added server", "name", server.Name, "address", server.Address)
	return nil
}

// UpdateServer updates an existing server configuration.
func (a *App) UpdateServer(originalName string, server *ServerConfig) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.syncRemoteConfigLocked()

	if a.clientCfg == nil {
		return fmt.Errorf("config not loaded")
	}

	if server.Name == "" {
		return fmt.Errorf("server name is required")
	}

	if server.Address == "" {
		return fmt.Errorf("server address is required")
	}
	if _, _, err := net.SplitHostPort(server.Address); err != nil {
		return fmt.Errorf("server address must be host:port (for example proxy.example.com:7080): %w", err)
	}

	// Find the server by original name
	var serverIndex = -1
	for i := range a.clientCfg.Servers {
		if a.clientCfg.Servers[i].Name == originalName {
			serverIndex = i
			break
		}
	}

	if serverIndex == -1 {
		return fmt.Errorf("server not found: %s", originalName)
	}

	// If renaming, check for duplicate names
	if server.Name != originalName {
		for _, s := range a.clientCfg.Servers {
			if s.Name == server.Name {
				return fmt.Errorf("server with name '%s' already exists", server.Name)
			}
		}
	}

	// Set default protocol if not specified
	protocol := server.Protocol
	if protocol == "" {
		protocol = "http"
	}

	// If this is set as default, clear default flag from other servers
	if server.IsDefault {
		for i := range a.clientCfg.Servers {
			a.clientCfg.Servers[i].IsDefault = false
		}
	}

	// Update the server
	a.clientCfg.Servers[serverIndex] = config.NamedServer{
		Name:      server.Name,
		Address:   server.Address,
		Protocol:  protocol,
		Username:  server.Username,
		Password:  server.Password,
		IsDefault: server.IsDefault,
	}

	// If this is the default server or was the active server, update the active connection
	if server.IsDefault || a.clientCfg.Server.Address == a.clientCfg.Servers[serverIndex].Address {
		a.clientCfg.Server.Address = server.Address
		a.clientCfg.Server.Protocol = protocol
		a.clientCfg.Server.Username = server.Username
		a.clientCfg.Server.Password = server.Password
		a.preferences.DefaultServer = server.Name
	}

	// Save config
	if err := a.persistConfigLocked(); err != nil {
		slog.Error("failed to save config after updating server", "error", err)
		return fmt.Errorf("failed to save config: %w", err)
	}

	slog.Info("updated server", "original_name", originalName, "new_name", server.Name)
	return nil
}

// DeleteServer removes a server from the configuration.
func (a *App) DeleteServer(serverName string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.syncRemoteConfigLocked()

	if a.clientCfg == nil {
		return fmt.Errorf("config not loaded")
	}

	// Find the server by name
	var serverIndex = -1
	var wasDefault bool
	var wasActive bool
	for i := range a.clientCfg.Servers {
		if a.clientCfg.Servers[i].Name == serverName {
			serverIndex = i
			wasDefault = a.clientCfg.Servers[i].IsDefault
			wasActive = a.clientCfg.Servers[i].Address == a.clientCfg.Server.Address
			break
		}
	}

	if serverIndex == -1 {
		return fmt.Errorf("server not found: %s", serverName)
	}

	// Remove the server
	a.clientCfg.Servers = append(a.clientCfg.Servers[:serverIndex], a.clientCfg.Servers[serverIndex+1:]...)

	// If the deleted server was the default or active, select a new default
	if (wasDefault || wasActive) && len(a.clientCfg.Servers) > 0 {
		// Set the first server as the new default
		a.clientCfg.Servers[0].IsDefault = true
		a.clientCfg.Server.Address = a.clientCfg.Servers[0].Address
		a.clientCfg.Server.Protocol = a.clientCfg.Servers[0].Protocol
		a.clientCfg.Server.Username = a.clientCfg.Servers[0].Username
		a.clientCfg.Server.Password = a.clientCfg.Servers[0].Password
		a.preferences.DefaultServer = a.clientCfg.Servers[0].Name
	} else if len(a.clientCfg.Servers) == 0 {
		// No servers left, clear the active connection
		a.clientCfg.Server.Address = ""
		a.clientCfg.Server.Protocol = "http"
		a.clientCfg.Server.Username = ""
		a.clientCfg.Server.Password = ""
		a.preferences.DefaultServer = ""
	}

	// Save config
	if err := a.persistConfigLocked(); err != nil {
		slog.Error("failed to save config after deleting server", "error", err)
		return fmt.Errorf("failed to save config: %w", err)
	}

	slog.Info("deleted server", "name", serverName)
	return nil
}

// SetDefaultServer sets a server as the default.
func (a *App) SetDefaultServer(serverName string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.syncRemoteConfigLocked()

	if a.clientCfg == nil {
		return fmt.Errorf("config not loaded")
	}

	// Find the server by name
	var found bool
	for i := range a.clientCfg.Servers {
		if a.clientCfg.Servers[i].Name == serverName {
			a.clientCfg.Servers[i].IsDefault = true
			found = true
		} else {
			a.clientCfg.Servers[i].IsDefault = false
		}
	}

	if !found {
		return fmt.Errorf("server not found: %s", serverName)
	}

	// Save config
	if err := a.persistConfigLocked(); err != nil {
		slog.Error("failed to save config after setting default server", "error", err)
		return fmt.Errorf("failed to save config: %w", err)
	}

	slog.Info("set default server", "name", serverName)
	return nil
}

// GetQuickSettings returns the current quick settings.
func (a *App) GetQuickSettings() (*QuickSettings, error) {
	// The service status is read without holding a.mu: it performs an API
	// request and takes the lock itself.
	vpnEnabled := false
	if a.serviceMode() {
		vpnEnabled = a.serviceStatus().VPNEnabled
	}

	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.remote == nil && a.client != nil {
		if vpnMgr := a.client.VPNManager(); vpnMgr != nil {
			vpnEnabled = vpnMgr.Status().Status == vpn.StatusConnected
		}
	}

	return &QuickSettings{
		AutoConnect:       a.preferences.AutoConnect,
		StartMinimized:    a.preferences.StartMinimized,
		ShowNotifications: a.preferences.ShowNotifications,
		VPNEnabled:        vpnEnabled,
		CurrentServer:     a.preferences.DefaultServer,
	}, nil
}

// UpdateQuickSettings updates the quick settings.
func (a *App) UpdateQuickSettings(settings *QuickSettings) error {
	a.mu.Lock()
	a.preferences.AutoConnect = settings.AutoConnect
	a.preferences.StartMinimized = settings.StartMinimized
	a.preferences.ShowNotifications = settings.ShowNotifications
	a.preferences.DefaultServer = settings.CurrentServer
	a.mu.Unlock()

	a.savePreferences()

	// Only touch the VPN when the setting actually changed: every settings
	// save used to enable or disable the VPN as a side effect, so saving an
	// unrelated toggle bounced the tunnel.
	currentlyEnabled := false
	a.mu.RLock()
	c := a.client
	a.mu.RUnlock()
	if a.serviceMode() {
		currentlyEnabled = a.serviceStatus().VPNEnabled
	} else if c != nil {
		if vpnMgr := c.VPNManager(); vpnMgr != nil {
			currentlyEnabled = vpnMgr.Status().Status == vpn.StatusConnected
		}
	}
	if settings.VPNEnabled == currentlyEnabled {
		return nil
	}
	if settings.VPNEnabled {
		return a.EnableVPN()
	}
	return a.DisableVPN()
}

// EnableVPN enables the VPN mode.
func (a *App) EnableVPN() error {
	if a.serviceMode() {
		if err := a.serviceSetVPN(true); err != nil {
			return err
		}
		slog.Info("VPN enabled", "service_mode", true)
		return nil
	}
	// Full lock: enabling the VPN mutates shared state (the VPN manager and
	// preferences); an RLock here allowed concurrent mutation.
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.client == nil {
		return fmt.Errorf("client not initialized")
	}

	vpnMgr := a.client.VPNManager()
	if vpnMgr == nil {
		return fmt.Errorf("VPN not configured")
	}

	if err := vpnMgr.Start(a.ctx); err != nil {
		return fmt.Errorf("failed to enable VPN: %w", err)
	}

	slog.Info("VPN enabled")
	return nil
}

// DisableVPN disables the VPN mode.
func (a *App) DisableVPN() error {
	if a.serviceMode() {
		if err := a.serviceSetVPN(false); err != nil {
			return err
		}
		slog.Info("VPN disabled", "service_mode", true)
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.client == nil {
		return nil
	}

	vpnMgr := a.client.VPNManager()
	if vpnMgr == nil {
		return nil
	}

	if err := vpnMgr.Stop(a.ctx); err != nil {
		return fmt.Errorf("failed to disable VPN: %w", err)
	}

	slog.Info("VPN disabled")
	return nil
}

// OpenWebDashboard opens the web dashboard in the default browser.
func (a *App) OpenWebDashboard() error {
	// Use the API listen address if configured (API server serves the Web UI)
	url := "http://" + defaultAPIListen
	if a.clientCfg != nil && a.clientCfg.API.Listen != "" {
		url = "http://" + a.clientCfg.API.Listen
	}

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to open browser: %w", err)
	}

	slog.Info("opened web dashboard", "url", url)
	return nil
}

// Quit exits the application.
func (a *App) Quit() error {
	a.savePreferences()
	// Actually quit. The old body saved preferences and returned — the
	// dashboard's Quit control was a no-op.
	if a.wailsApp != nil {
		a.wailsApp.Quit()
	}
	return nil
}

// IsConnected returns whether we're connected to the server.
func (a *App) IsConnected() bool {
	if a.serviceMode() {
		running, err := a.svc.Running()
		return err == nil && running
	}
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.client == nil {
		return false
	}
	return a.client.Running()
}

// GetProxyAddresses returns the proxy listen addresses.
func (a *App) GetProxyAddresses() map[string]string {
	a.mu.RLock()
	defer a.mu.RUnlock()

	result := map[string]string{
		"http":   "",
		"socks5": "",
	}

	if a.clientCfg != nil {
		result["http"] = a.clientCfg.Proxy.HTTP.Listen
		result["socks5"] = a.clientCfg.Proxy.SOCKS5.Listen
	}

	return result
}

// GetProxySettings returns the current proxy settings.
func (a *App) GetProxySettings() (*ProxySettings, error) {
	if a.serviceMode() {
		a.mu.Lock()
		a.syncRemoteConfigLocked()
		a.mu.Unlock()
	}
	a.mu.RLock()
	defer a.mu.RUnlock()

	settings := &ProxySettings{ServerProtocol: "http"}

	if a.clientCfg != nil {
		settings.ServerAddress = a.clientCfg.Server.Address
		settings.ServerProtocol = a.clientCfg.Server.Protocol
		if settings.ServerProtocol == "" {
			settings.ServerProtocol = "http"
		}

		settings.HTTPProxyPort = extractPort(a.clientCfg.Proxy.HTTP.Listen)
		settings.SOCKS5ProxyPort = extractPort(a.clientCfg.Proxy.SOCKS5.Listen)
		allowed := a.clientCfg.API.AllowedConfigUpdates
		settings.PortsReadOnly = a.remote != nil && len(allowed) > 0 && !slices.Contains(allowed, "proxy")
	}

	return settings, nil
}

// UpdateProxySettings updates the proxy settings.
func (a *App) UpdateProxySettings(settings *ProxySettings) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.syncRemoteConfigLocked()

	if a.clientCfg == nil {
		return fmt.Errorf("config not loaded")
	}
	if err := validateProxySettings(settings); err != nil {
		return err
	}

	// Stage changes so a rejected update cannot change the displayed config.
	cfg := *a.clientCfg
	cfg.Server.Address = settings.ServerAddress
	cfg.Server.Protocol = settings.ServerProtocol

	// Compare ports before replacing a listener, preserving its configured
	// bind address when a user edits only the upstream.
	httpChanged := settings.HTTPProxyPort > 0 && settings.HTTPProxyPort != extractPort(cfg.Proxy.HTTP.Listen)
	socksChanged := settings.SOCKS5ProxyPort > 0 && settings.SOCKS5ProxyPort != extractPort(cfg.Proxy.SOCKS5.Listen)
	if httpChanged {
		cfg.Proxy.HTTP.Listen = fmt.Sprintf("127.0.0.1:%d", settings.HTTPProxyPort)
	}
	if socksChanged {
		cfg.Proxy.SOCKS5.Listen = fmt.Sprintf("127.0.0.1:%d", settings.SOCKS5ProxyPort)
	}

	payload := activeServerUpdates
	if httpChanged || socksChanged {
		httpPort := extractPort(cfg.Proxy.HTTP.Listen)
		if httpPort > 0 && httpPort == extractPort(cfg.Proxy.SOCKS5.Listen) {
			return fmt.Errorf("the HTTP and SOCKS5 proxies cannot share port %d", httpPort)
		}
		payload = proxyConfigUpdates
	}
	if err := a.persistLocked(&cfg, payload); err != nil {
		slog.Error("failed to save config", "error", err)
		return fmt.Errorf("failed to save config: %w", err)
	}
	*a.clientCfg = cfg
	slog.Info("proxy settings saved", "service_mode", a.remote != nil, "path", a.configPath)

	return nil
}

// RestartClient restarts the embedded client with the updated configuration.
func (a *App) RestartClient() error {
	if a.serviceMode() {
		if err := a.serviceRestart(); err != nil {
			return err
		}
		slog.Info("client service restarted")
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.client != nil {
		slog.Info("stopping client for restart")
		if err := a.client.Stop(a.ctx); err != nil {
			slog.Error("failed to stop client", "error", err)
		}
		a.client = nil
	}

	// Reload config if we have a config path
	if a.configPath != "" {
		cfg := config.DefaultClientConfig()
		if err := config.LoadAndValidate(a.configPath, &cfg); err != nil {
			slog.Warn("failed to reload config, using current", "error", err)
		} else {
			prepareClientConfig(&cfg)
			a.clientCfg = &cfg
		}
	}

	if a.clientCfg == nil {
		return fmt.Errorf("no config available")
	}

	// Create new client
	c, err := client.New(a.clientCfg)
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}
	a.client = c

	// Set config path so the embedded client can save config changes
	if a.configPath != "" {
		c.SetConfigPath(a.configPath)
	}

	// Start client
	if err := c.Start(a.ctx); err != nil {
		return fmt.Errorf("start client: %w", err)
	}

	slog.Info("client restarted successfully",
		"http_proxy", a.clientCfg.Proxy.HTTP.Listen,
		"socks5_proxy", a.clientCfg.Proxy.SOCKS5.Listen,
	)

	return nil
}

// validateProxySettings checks the proxy settings form before it is applied.
// A zero port means "keep the current listener".
func validateProxySettings(settings *ProxySettings) error {
	if settings == nil {
		return fmt.Errorf("proxy settings are required")
	}
	if settings.ServerAddress != "" {
		host, port, err := net.SplitHostPort(settings.ServerAddress)
		portNumber, portErr := strconv.Atoi(port)
		if err != nil || host == "" || strings.ContainsAny(host, "/?#@ \t\r\n") || portErr != nil || portNumber < 1 || portNumber > maxPort {
			return fmt.Errorf("server address must be host:port (for example proxy.example.com:7080)")
		}
	}
	for _, port := range []int{settings.HTTPProxyPort, settings.SOCKS5ProxyPort} {
		if port < 0 || port > maxPort {
			return fmt.Errorf("proxy port %d is out of range (1-%d)", port, maxPort)
		}
	}
	return nil
}

// extractPort extracts the port number from an address string like "127.0.0.1:3128".
func extractPort(addr string) int {
	if addr == "" {
		return 0
	}
	// Find the last colon (handles IPv6)
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			port := 0
			for j := i + 1; j < len(addr); j++ {
				if addr[j] >= '0' && addr[j] <= '9' {
					port = port*10 + int(addr[j]-'0')
				}
			}
			return port
		}
	}
	return 0
}

// loadPreferences loads user preferences from disk.
func (a *App) loadPreferences() {
	configDir, err := os.UserConfigDir()
	if err != nil {
		slog.Warn("failed to get config dir", "error", err)
		return
	}

	prefsPath := filepath.Join(configDir, "bifrost", "quick-preferences.json")
	data, err := os.ReadFile(prefsPath)
	if err != nil {
		if !os.IsNotExist(err) {
			slog.Warn("failed to read preferences", "error", err)
		}
		return
	}

	if err := json.Unmarshal(data, a.preferences); err != nil {
		slog.Warn("failed to parse preferences", "error", err)
	}
}

// savePreferences saves user preferences to disk.
func (a *App) savePreferences() {
	configDir, err := os.UserConfigDir()
	if err != nil {
		slog.Warn("failed to get config dir", "error", err)
		return
	}

	bifrostDir := filepath.Join(configDir, "bifrost")
	if err := os.MkdirAll(bifrostDir, 0700); err != nil {
		slog.Warn("failed to create config dir", "error", err)
		return
	}

	prefsPath := filepath.Join(bifrostDir, "quick-preferences.json")

	a.mu.RLock()
	data, err := json.MarshalIndent(a.preferences, "", "  ")
	a.mu.RUnlock()

	if err != nil {
		slog.Warn("failed to marshal preferences", "error", err)
		return
	}

	if err := os.WriteFile(prefsPath, data, 0600); err != nil {
		slog.Warn("failed to write preferences", "error", err)
	}
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/rennerdo30/bifrost-proxy/internal/config"
)

// fakeService is a serviceController plus a fake of the service's local API.
// The API answers only while the fake service is running, like the real one.
type fakeService struct {
	mu         sync.Mutex
	running    bool
	starts     int
	stops      int
	configPath string

	cfg     config.ClientConfig
	updates []map[string]any
	vpnOn   bool
	csrfBad bool
}

func (f *fakeService) Installed() bool { return true }
func (f *fakeService) Running() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running, nil
}
func (f *fakeService) Start() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = true
	f.starts++
	return nil
}
func (f *fakeService) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = false
	f.stops++
	return nil
}
func (f *fakeService) ConfigPath() string { return f.configPath }

func (f *fakeService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.running {
		http.Error(w, "service stopped", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodGet && r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
		f.csrfBad = true
		http.Error(w, "CSRF", http.StatusForbidden)
		return
	}
	switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api/v1") {
	case "GET /status":
		_ = json.NewEncoder(w).Encode(StatusResponse{
			Status: "running", ServerConnected: true, ServerAddress: f.cfg.Server.Address,
			VPNEnabled: f.vpnOn, BytesSent: 42,
		})
	case "GET /config":
		_ = json.NewEncoder(w).Encode(f.cfg)
	case "PUT /config":
		var u map[string]any
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(f.cfg.API.AllowedConfigUpdates) > 0 {
			for key := range u {
				if !slices.Contains(f.cfg.API.AllowedConfigUpdates, key) {
					http.Error(w, "config update is restricted", http.StatusBadRequest)
					return
				}
			}
		}
		f.updates = append(f.updates, u)
		if raw, ok := u["servers"]; ok {
			data, _ := json.Marshal(raw)
			var servers []config.NamedServer
			_ = json.Unmarshal(data, &servers)
			f.cfg.Servers = servers
		}
		_, _ = w.Write([]byte(`{"status":"updated"}`))
	case "POST /server/select":
		var req struct{ Server string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		for _, s := range f.cfg.Servers {
			if s.Name == req.Server {
				f.cfg.Server.Address = s.Address
				return
			}
		}
		http.Error(w, "unknown server", http.StatusBadRequest)
	case "POST /vpn/enable":
		f.vpnOn = true
	case "POST /vpn/disable":
		f.vpnOn = false
	default:
		http.NotFound(w, r)
	}
}

// newServiceModeApp starts an App in service mode against a fake service.
func newServiceModeApp(t *testing.T, autoConnect bool) (*App, *fakeService) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("AppData", t.TempDir())

	fake := &fakeService{cfg: config.DefaultClientConfig()}
	fake.cfg.Server.Address = "upstream.example:7080"
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	// The GUI reads the API address from the service's config file.
	cfgFile := filepath.Join(t.TempDir(), "client.yaml")
	fileCfg := config.DefaultClientConfig()
	fileCfg.API.Enabled = true
	fileCfg.API.Listen = strings.TrimPrefix(srv.URL, "http://")
	if err := config.Save(cfgFile, &fileCfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	fake.configPath = cfgFile

	prev := newServiceControllerFn
	newServiceControllerFn = func(string) serviceController { return fake }
	t.Cleanup(func() { newServiceControllerFn = prev })

	a := NewApp()
	a.preferences.AutoConnect = autoConnect
	if err := a.ServiceStartup(context.Background(), application.ServiceOptions{}); err != nil {
		t.Fatalf("ServiceStartup() error = %v", err)
	}
	t.Cleanup(func() { _ = a.ServiceShutdown() })
	return a, fake
}

func TestServiceModeDetected(t *testing.T) {
	a, _ := newServiceModeApp(t, false)
	if got := a.GetMode(); got != serviceModeName {
		t.Fatalf("GetMode() = %q, want %q", got, serviceModeName)
	}
	if a.client != nil {
		t.Fatal("service mode must not embed a client (it would bind the service's ports)")
	}
}

func TestServiceModeConnectDisconnect(t *testing.T) {
	a, fake := newServiceModeApp(t, false)

	st, _ := a.GetStatus()
	if st.Status != "stopped" {
		t.Fatalf("status before connect = %q, want stopped", st.Status)
	}
	if err := a.Connect(); err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	if !a.IsConnected() || fake.starts != 1 {
		t.Fatalf("Connect() did not start the service (starts=%d)", fake.starts)
	}
	st, _ = a.GetStatus()
	if st.Status != "running" || !st.ServerConnected || st.BytesSent != 42 {
		t.Fatalf("status = %+v, want the service's live status", st)
	}
	if err := a.Disconnect(); err != nil {
		t.Fatalf("Disconnect() error = %v", err)
	}
	if a.IsConnected() || fake.stops != 1 {
		t.Fatal("Disconnect() did not stop the service")
	}
}

func TestServiceModeAutoConnect(t *testing.T) {
	_, fake := newServiceModeApp(t, true)
	deadline := time.Now().Add(testPollTimeout)
	for {
		if running, _ := fake.Running(); running {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("auto-connect did not start the stopped service")
		}
		time.Sleep(testPollInterval)
	}
}

func TestServiceModeServerEditsGoThroughAPI(t *testing.T) {
	a, fake := newServiceModeApp(t, false)
	if err := a.Connect(); err != nil {
		t.Fatalf("Connect() error = %v", err)
	}

	if err := a.AddServer(&ServerConfig{Name: "Backup", Address: "b.example:1080", Protocol: "socks5"}); err != nil {
		t.Fatalf("AddServer() error = %v", err)
	}
	if len(fake.updates) != 1 {
		t.Fatalf("AddServer sent %d config updates, want 1", len(fake.updates))
	}
	if _, ok := fake.updates[0]["servers"]; !ok {
		t.Fatal("config update did not carry the server list")
	}
	if fake.csrfBad {
		t.Fatal("state-changing request lacked the X-Requested-With header")
	}

	servers, err := a.GetServers()
	if err != nil || len(servers) != 1 || servers[0].Name != "Backup" {
		t.Fatalf("GetServers() = %+v, %v; want the service's list", servers, err)
	}

	if err := a.SelectServer("Backup"); err != nil {
		t.Fatalf("SelectServer() error = %v", err)
	}
	if fake.cfg.Server.Address != "b.example:1080" {
		t.Fatalf("SelectServer did not reach the service: %q", fake.cfg.Server.Address)
	}
}

func TestServiceModeEditWhileStopped(t *testing.T) {
	a, _ := newServiceModeApp(t, false)
	err := a.AddServer(&ServerConfig{Name: "X", Address: "x.example:1"})
	if !errors.Is(err, errServiceStopped) {
		t.Fatalf("AddServer() on a stopped service = %v, want errServiceStopped", err)
	}
}

func TestServiceModeVPNAndRestart(t *testing.T) {
	a, fake := newServiceModeApp(t, false)
	if err := a.Connect(); err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	if err := a.EnableVPN(); err != nil || !fake.vpnOn {
		t.Fatalf("EnableVPN() = %v, vpn=%v", err, fake.vpnOn)
	}
	qs, _ := a.GetQuickSettings()
	if !qs.VPNEnabled {
		t.Error("quick settings must report the service's VPN state")
	}
	if err := a.DisableVPN(); err != nil || fake.vpnOn {
		t.Fatalf("DisableVPN() = %v, vpn=%v", err, fake.vpnOn)
	}
	if err := a.RestartClient(); err != nil {
		t.Fatalf("RestartClient() error = %v", err)
	}
	if fake.stops != 1 || fake.starts != 2 {
		t.Fatalf("RestartClient() stops=%d starts=%d, want 1/2", fake.stops, fake.starts)
	}
}

func TestEmbeddedModeName(t *testing.T) {
	if got := NewApp().GetMode(); got != embeddedModeName {
		t.Fatalf("GetMode() = %q, want %q", got, embeddedModeName)
	}
}

func TestConfigFlagFromCommandLine(t *testing.T) {
	cases := map[string]string{
		`"C:\Program Files\Bifrost\bifrost-client.exe" -c "C:\ProgramData\Bifrost\client.yaml"`: `C:\ProgramData\Bifrost\client.yaml`,
		`C:\bifrost\bifrost-client.exe --config C:\cfg\client.yaml`:                             `C:\cfg\client.yaml`,
		`bifrost-client.exe --config="C:\a b\c.yaml"`:                                           `C:\a b\c.yaml`,
		`bifrost-client.exe -c=client.yaml`:                                                     `client.yaml`,
		`bifrost-client.exe`:                                                                    "",
		`bifrost-client.exe -c`:                                                                 "",
	}
	for in, want := range cases {
		if got := configFlagFromCommandLine(in); got != want {
			t.Errorf("configFlagFromCommandLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWaitForTimesOut(t *testing.T) {
	start := time.Now()
	err := waitFor(10*time.Millisecond, func() (bool, error) { return false, nil })
	if err == nil {
		t.Fatal("waitFor() must time out")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("waitFor() overran its timeout")
	}
	if err := waitFor(time.Second, func() (bool, error) { return false, os.ErrClosed }); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("waitFor() = %v, want the condition's error", err)
	}
}

// TestServiceModeProxySettingsOmitUnchangedListeners covers the upstream
// address form in service mode: the installed service refuses the "proxy"
// key, so it may only be sent when the listener ports really changed.
func TestServiceModeProxySettingsOmitUnchangedListeners(t *testing.T) {
	a, fake := newServiceModeApp(t, false)
	if err := a.Connect(); err != nil {
		t.Fatalf("Connect() error = %v", err)
	}

	ps, err := a.GetProxySettings()
	if err != nil {
		t.Fatalf("GetProxySettings() error = %v", err)
	}
	ps.ServerAddress = "other.example:7080"
	if err := a.UpdateProxySettings(ps); err != nil {
		t.Fatalf("UpdateProxySettings() error = %v", err)
	}
	if len(fake.updates) != 1 {
		t.Fatalf("sent %d config updates, want 1", len(fake.updates))
	}
	if _, ok := fake.updates[0]["proxy"]; ok {
		t.Fatal("an upstream-only edit must not send the proxy listeners")
	}
	if _, ok := fake.updates[0]["server"]; !ok {
		t.Fatal("the upstream edit did not carry the server")
	}

	ps.HTTPProxyPort += 2
	if err := a.UpdateProxySettings(ps); err != nil {
		t.Fatalf("UpdateProxySettings() error = %v", err)
	}
	if _, ok := fake.updates[1]["proxy"]; !ok {
		t.Fatal("a port change must send the proxy listeners")
	}
}

func TestServiceModeRestrictedProxySettings(t *testing.T) {
	a, fake := newServiceModeApp(t, false)
	fake.cfg.API.AllowedConfigUpdates = []string{"server"}
	fake.cfg.Proxy.HTTP.Listen = "0.0.0.0:7380"
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	settings, err := a.GetProxySettings()
	if err != nil {
		t.Fatal(err)
	}
	if !settings.PortsReadOnly {
		t.Fatal("the service's allowlist should make listeners read-only")
	}

	settings.ServerAddress = "other.example:7080"
	if err := a.UpdateProxySettings(settings); err != nil {
		t.Fatal(err)
	}
	if got := a.clientCfg.Proxy.HTTP.Listen; got != "0.0.0.0:7380" {
		t.Fatalf("upstream edit changed HTTP listener to %q", got)
	}
	settings.HTTPProxyPort += 2
	if err := a.UpdateProxySettings(settings); err == nil {
		t.Fatal("listener edit should be rejected")
	}
	if got := a.clientCfg.Proxy.HTTP.Listen; got != "0.0.0.0:7380" {
		t.Fatalf("rejected update changed local HTTP listener to %q", got)
	}
}

func TestServiceModeStoppedStatusReportsUpstream(t *testing.T) {
	a, _ := newServiceModeApp(t, false)
	if err := a.Connect(); err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	// Loads the service's config into the GUI's view.
	if _, err := a.GetProxySettings(); err != nil {
		t.Fatalf("GetProxySettings() error = %v", err)
	}
	if err := a.Disconnect(); err != nil {
		t.Fatalf("Disconnect() error = %v", err)
	}
	st, _ := a.GetStatus()
	if st.Status != "stopped" || st.ServerAddress != "upstream.example:7080" {
		t.Fatalf("stopped status = %+v, want the last known upstream", st)
	}
}

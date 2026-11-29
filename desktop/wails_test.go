package main

import (
	"context"
	"testing"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/rennerdo30/bifrost-proxy/internal/config"
)

// TestPrepareClientConfig pins the settings the desktop app forces on every
// loaded client config.
func TestPrepareClientConfig(t *testing.T) {
	cfg := config.DefaultClientConfig()
	cfg.API.Enabled = false
	cfg.API.Listen = ""
	cfg.Tray.Enabled = true

	prepareClientConfig(&cfg)

	if !cfg.API.Enabled {
		t.Error("API must be enabled: it serves the web dashboard")
	}
	if cfg.API.Listen != defaultAPIListen {
		t.Errorf("API listen = %q, want %q", cfg.API.Listen, defaultAPIListen)
	}
	if cfg.Tray.Enabled {
		t.Error("client tray must be disabled: the app draws its own tray")
	}
}

// TestPrepareClientConfigKeepsListen keeps a configured API address.
func TestPrepareClientConfigKeepsListen(t *testing.T) {
	const custom = "127.0.0.1:9999"
	cfg := config.DefaultClientConfig()
	cfg.API.Listen = custom

	prepareClientConfig(&cfg)

	if cfg.API.Listen != custom {
		t.Errorf("API listen = %q, want %q", cfg.API.Listen, custom)
	}
}

// TestWailsHooksWithoutRuntime exercises the Wails-facing methods on an App
// that was never attached to a Wails application, as in unit tests or before
// the app runs: none of them may panic.
func TestWailsHooksWithoutRuntime(t *testing.T) {
	a := NewApp()
	a.showQuickAccess()
	a.setupTray(nil)
	if a.tray != nil {
		t.Error("setupTray must not create a tray without a Wails application")
	}
	if err := a.Quit(); err != nil {
		t.Errorf("Quit() error = %v", err)
	}
}

// TestServiceLifecycle runs the Wails service hooks with auto-connect off, so
// no listeners are opened, and checks that shutdown cancels the app context.
func TestServiceLifecycle(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("AppData", t.TempDir())
	t.Chdir(t.TempDir())

	a := NewApp()
	a.preferences.AutoConnect = false
	// startup reloads preferences from disk; the temp dirs above hold none,
	// so the field set here survives.
	if err := a.ServiceStartup(context.Background(), application.ServiceOptions{}); err != nil {
		t.Fatalf("ServiceStartup() error = %v", err)
	}
	if a.client == nil {
		t.Fatal("ServiceStartup() did not build the client")
	}
	if a.client.Running() {
		t.Error("client must stay stopped with auto-connect off")
	}
	ctx := a.ctx
	if err := a.ServiceShutdown(); err != nil {
		t.Fatalf("ServiceShutdown() error = %v", err)
	}
	if ctx.Err() == nil {
		t.Error("ServiceShutdown() did not cancel the app context")
	}
}

func TestStartHidden(t *testing.T) {
	if !startHidden([]string{"--foo", hiddenFlag}) {
		t.Error("startHidden must find the flag")
	}
	if startHidden([]string{"--hiddenx"}) || startHidden(nil) {
		t.Error("startHidden must match exactly")
	}
}

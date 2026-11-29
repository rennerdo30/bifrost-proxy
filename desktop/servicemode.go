package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/rennerdo30/bifrost-proxy/internal/config"
	"github.com/rennerdo30/bifrost-proxy/internal/version"
)

// Service mode
//
// When the client service is installed (Windows: the "bifrost-client"
// service, normally set up by the installer), the GUI does not embed a second
// client — both would bind the same proxy ports. It drives the service:
//
//   - Connect / Disconnect start and stop the service. The installer grants
//     interactive users that right, so no elevation prompt appears.
//   - Status, server selection and VPN go through the service's local API.
//   - Server and listener edits are applied with PUT /api/v1/config, which
//     also writes them to the service's config file.

// errServiceStopped explains why an edit cannot be applied right now.
var errServiceStopped = errors.New("the Bifrost service is not running; connect first")

// serviceModeName and embeddedModeName are the values GetMode reports.
const (
	serviceModeName  = "service"
	embeddedModeName = "embedded"
)

// initServiceMode prepares the App to drive an installed client service.
func (a *App) initServiceMode(ctl serviceController) {
	a.svc = ctl
	a.configPath = ctl.ConfigPath()

	// The service's config tells us where its API listens and whether it
	// needs a token. If the file is unreadable, fall back to the defaults the
	// installer writes.
	cfg := config.DefaultClientConfig()
	if a.configPath != "" {
		if err := config.LoadAndValidate(a.configPath, &cfg); err != nil {
			slog.Warn("cannot read the service config; using defaults", "path", a.configPath, "error", err)
			cfg = config.DefaultClientConfig()
		}
	}
	listen := cfg.API.Listen
	if listen == "" {
		listen = defaultAPIListen
	}
	cfg.API.Listen = listen
	a.clientCfg = &cfg
	a.remote = newRemoteClient(listen, cfg.API.Token)

	slog.Info("client service detected; running in service mode",
		"service", clientServiceName, "config", a.configPath, "api", listen)

	if !a.preferences.AutoConnect {
		return
	}
	if running, err := ctl.Running(); err == nil && running {
		return
	}
	go func() {
		if err := a.serviceConnect(); err != nil {
			slog.Error("auto-connect could not start the client service", "error", err)
		}
	}()
}

// GetMode reports whether the GUI embeds its own client ("embedded") or
// controls the installed client service ("service").
func (a *App) GetMode() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.remote != nil {
		return serviceModeName
	}
	return embeddedModeName
}

// apiContext returns a request context derived from the app context.
func (a *App) apiContext() (context.Context, context.CancelFunc) {
	parent := a.ctx
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(parent, remoteRequestTimeout)
}

// persistConfigLocked writes the server settings in a.clientCfg back: to the config file in embedded
// mode, through the service API in service mode. Callers hold a.mu.
func (a *App) persistConfigLocked() error {
	return a.persistLocked(serverConfigUpdates)
}

// persistProxyLocked is persistConfigLocked for the proxy settings form,
// which also changes the local listeners.
func (a *App) persistProxyLocked() error {
	return a.persistLocked(proxyConfigUpdates)
}

func (a *App) persistLocked(payload func(*config.ClientConfig) map[string]any) error {
	if a.remote != nil {
		ctx, cancel := a.apiContext()
		defer cancel()
		if err := a.remote.UpdateConfig(ctx, payload(a.clientCfg)); err != nil {
			if running, rerr := a.svc.Running(); rerr == nil && !running {
				return errServiceStopped
			}
			return err
		}
		return nil
	}
	if a.configPath == "" {
		return nil
	}
	return config.Save(a.configPath, a.clientCfg)
}

// syncRemoteConfigLocked refreshes a.clientCfg from the running service so
// edits start from its current state. A stopped service keeps the last known
// config. Callers hold a.mu.
func (a *App) syncRemoteConfigLocked() {
	if a.remote == nil {
		return
	}
	if running, err := a.svc.Running(); err != nil || !running {
		return
	}
	ctx, cancel := a.apiContext()
	defer cancel()
	cfg, err := a.remote.Config(ctx)
	if err != nil {
		slog.Warn("failed to refresh config from the client service", "error", err)
		return
	}
	// Keep the API address the GUI connected with; the service reports its
	// own view, which is the same unless it was edited and not restarted.
	cfg.API.Listen = a.clientCfg.API.Listen
	a.clientCfg = cfg
}

// serviceConnect starts the client service and waits until its API answers.
func (a *App) serviceConnect() error {
	if err := a.svc.Start(); err != nil {
		return err
	}
	return waitFor(serviceStartTimeout, func() (bool, error) {
		ctx, cancel := a.apiContext()
		defer cancel()
		_, err := a.remote.Status(ctx)
		return err == nil, nil
	})
}

// serviceStatus builds the status from the service state and its API.
func (a *App) serviceStatus() *StatusResponse {
	status := &StatusResponse{
		Version:   version.Short(),
		Timestamp: time.Now(),
	}
	running, err := a.svc.Running()
	if err != nil {
		status.Status = "error"
		status.LastError = err.Error()
		return status
	}
	if !running {
		status.Status = "stopped"
		return status
	}
	ctx, cancel := a.apiContext()
	defer cancel()
	remote, err := a.remote.Status(ctx)
	if err != nil {
		// Running but not answering yet (still starting) or misconfigured.
		status.Status = "running"
		status.LastError = err.Error()
		return status
	}
	return remote
}

// serviceRestart stops and starts the service so listener changes apply.
func (a *App) serviceRestart() error {
	if err := a.svc.Stop(); err != nil {
		return fmt.Errorf("restart client service: %w", err)
	}
	return a.serviceConnect()
}

// serviceSetVPN toggles VPN mode in the running service.
func (a *App) serviceSetVPN(enabled bool) error {
	ctx, cancel := a.apiContext()
	defer cancel()
	if err := a.remote.SetVPN(ctx, enabled); err != nil {
		return fmt.Errorf("set VPN mode: %w", err)
	}
	return nil
}

package main

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// trayRefreshInterval is how often the tray re-reads the connection state to
// keep its Connect/Disconnect item and tooltip current.
const trayRefreshInterval = 5 * time.Second

// trayStrings are the labels of the native tray menu. The menu is drawn by
// the OS, so it cannot use the React UI's text; it follows the system language.
type trayStrings struct {
	show, connect, disconnect, dashboard, quit string
	tooltipConnected, tooltipDisconnected      string
}

var trayText = map[uiLanguage]trayStrings{
	langEnglish: {
		show:                "Show Bifrost",
		connect:             "Connect",
		disconnect:          "Disconnect",
		dashboard:           "Open Web Dashboard",
		quit:                "Quit Bifrost",
		tooltipConnected:    "Bifrost: connected",
		tooltipDisconnected: "Bifrost: disconnected",
	},
	langGerman: {
		show:                "Bifrost anzeigen",
		connect:             "Verbinden",
		disconnect:          "Trennen",
		dashboard:           "Web-Dashboard öffnen",
		quit:                "Bifrost beenden",
		tooltipConnected:    "Bifrost: verbunden",
		tooltipDisconnected: "Bifrost: getrennt",
	},
}

// trayController owns the system tray icon and its menu.
type trayController struct {
	app      *App
	tray     *application.SystemTray
	connItem *application.MenuItem
	text     trayStrings

	mu        sync.Mutex
	connected bool
}

// setupTray creates the tray icon and menu. It must run after attach and
// before the Wails app starts.
func (a *App) setupTray(icon []byte) {
	if a.wailsApp == nil {
		return
	}

	t := &trayController{app: a, text: trayText[detectLanguage()]}
	t.tray = a.wailsApp.SystemTray.New()
	t.tray.SetIcon(icon)
	t.tray.SetTooltip(t.text.tooltipDisconnected)

	menu := a.wailsApp.NewMenu()
	menu.Add(t.text.show).OnClick(func(*application.Context) {
		a.showQuickAccess()
	})
	menu.AddSeparator()
	t.connItem = menu.Add(t.text.connect).OnClick(func(*application.Context) {
		t.toggleConnection()
	})
	menu.Add(t.text.dashboard).OnClick(func(*application.Context) {
		if err := a.OpenWebDashboard(); err != nil {
			slog.Error("failed to open web dashboard from tray", "error", err)
		}
	})
	menu.AddSeparator()
	menu.Add(t.text.quit).OnClick(func(*application.Context) {
		if err := a.Quit(); err != nil {
			slog.Error("failed to quit from tray", "error", err)
		}
	})
	t.tray.SetMenu(menu)

	// A left click shows the window; the menu stays on right click.
	t.tray.OnClick(a.showQuickAccess)

	a.tray = t
}

// toggleConnection connects or disconnects depending on the current state.
func (t *trayController) toggleConnection() {
	var err error
	if t.app.IsConnected() {
		err = t.app.Disconnect()
	} else {
		err = t.app.Connect()
	}
	if err != nil {
		slog.Error("tray connection toggle failed", "error", err)
	}
	t.refresh()
}

// refresh updates the menu label and tooltip from the current state. It only
// touches the native menu when the state changed.
func (t *trayController) refresh() {
	connected := t.app.IsConnected()

	t.mu.Lock()
	changed := connected != t.connected
	t.connected = connected
	t.mu.Unlock()
	if !changed {
		return
	}

	if connected {
		t.connItem.SetLabel(t.text.disconnect)
		t.tray.SetTooltip(t.text.tooltipConnected)
	} else {
		t.connItem.SetLabel(t.text.connect)
		t.tray.SetTooltip(t.text.tooltipDisconnected)
	}
}

// run refreshes the tray state until ctx is canceled.
func (t *trayController) run(ctx context.Context) {
	t.refresh()
	ticker := time.NewTicker(trayRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			t.refresh()
		}
	}
}

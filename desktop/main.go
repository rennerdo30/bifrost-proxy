// Package main is the entry point for the Bifrost Quick Access desktop application.
// This Wails-based app provides a lightweight popup interface for normal users
// while the full web dashboard remains available for power users.
package main

import (
	"embed"
	"log/slog"
	"os"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed build/appicon.png
var appIcon []byte

const (
	// appName is the application name shown by the OS (menus, task switcher).
	appName = "Bifrost Quick Access"

	// singleInstanceID identifies the app for the single-instance lock, so a
	// second launch (autostart plus a manual start, or a double click on the
	// shortcut) focuses the running window instead of starting another client.
	singleInstanceID = "dev.renner.bifrost.quick"

	// Window geometry: a compact popup that can grow a little.
	windowWidth     = 340
	windowHeight    = 580
	windowMinWidth  = 300
	windowMinHeight = 500
	windowMaxWidth  = 450
	windowMaxHeight = 700

	// hiddenFlag starts the app in the tray with the window hidden. The
	// Windows installer's sign-in autostart entry passes it.
	hiddenFlag = "--hidden"
)

// backgroundColour is the window background shown before the frontend paints
// (#0a0e17, the dashboard's base color).
var backgroundColour = application.NewRGB(10, 14, 23)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	desktop := NewApp()
	// Preferences must be loaded before the window options are built, or the
	// Start Minimized preference below reads its default.
	desktop.loadPreferences()

	app := application.New(application.Options{
		Name:        appName,
		Description: "Quick access GUI for the Bifrost proxy client",
		Icon:        appIcon,
		Services: []application.Service{
			application.NewService(desktop),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: singleInstanceID,
			OnSecondInstanceLaunch: func(application.SecondInstanceData) {
				desktop.showQuickAccess()
			},
		},
		Mac: application.MacOptions{
			// The tray keeps the app alive; closing the window only hides it.
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
		Windows: application.WindowsOptions{
			DisableQuitOnLastWindowClosed: true,
		},
		Linux: application.LinuxOptions{
			DisableQuitOnLastWindowClosed: true,
			ProgramName:                   "bifrost-quick",
		},
	})

	window := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             "main",
		Title:            appName,
		Width:            windowWidth,
		Height:           windowHeight,
		MinWidth:         windowMinWidth,
		MinHeight:        windowMinHeight,
		MaxWidth:         windowMaxWidth,
		MaxHeight:        windowMaxHeight,
		BackgroundColour: backgroundColour,
		URL:              "/",
		// Honor the persisted Start Minimized preference and the autostart
		// flag: the app then starts in the tray only.
		Hidden: desktop.preferences.StartMinimized || startHidden(os.Args[1:]),
		Windows: application.WindowsWindow{
			Theme: application.Dark,
		},
		Mac: application.MacWindow{
			TitleBar: application.MacTitleBar{
				AppearsTransparent: true,
				FullSizeContent:    true,
			},
			Appearance: application.NSAppearanceNameDarkAqua,
			Backdrop:   application.MacBackdropTranslucent,
		},
		Linux: application.LinuxWindow{
			Icon: appIcon,
		},
	})

	// Closing the window hides it to the tray; Quit (tray menu or the app's
	// own Quit button) is the only way to exit, so an accidental close never
	// stops the embedded client.
	window.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		window.Hide()
		e.Cancel()
	})

	desktop.attach(app, window)
	desktop.setupTray(appIcon)
	desktop.listenForExitRequest()

	if err := app.Run(); err != nil {
		slog.Error("failed to start application", "error", err)
		os.Exit(1)
	}
}

// startHidden reports whether the command line asks to start in the tray.
func startHidden(args []string) bool {
	for _, a := range args {
		if a == hiddenFlag {
			return true
		}
	}
	return false
}

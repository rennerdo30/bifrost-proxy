package main

import (
	"log/slog"

	"golang.org/x/sys/windows"
)

// exitEventName is a session-local event the installer sets to ask a running
// Bifrost Quick Access to quit before files are replaced. Closing the window
// only hides it to the tray, so the installer cannot use WM_CLOSE.
// Keep in sync with packaging/windows/bifrost.nsi.
const exitEventName = `Local\BifrostQuickAccess.Exit`

// listenForExitRequest quits the app when the installer signals the exit
// event. It is a no-op when the event cannot be created.
func (a *App) listenForExitRequest() {
	name, err := windows.UTF16PtrFromString(exitEventName)
	if err != nil {
		return
	}
	// Manual-reset, initially non-signaled.
	h, err := windows.CreateEvent(nil, 1, 0, name)
	if err != nil {
		slog.Warn("cannot create the installer exit event", "error", err)
		return
	}
	go func() {
		defer windows.CloseHandle(h) //nolint:errcheck // best-effort handle release
		if ev, err := windows.WaitForSingleObject(h, windows.INFINITE); err != nil || ev != windows.WAIT_OBJECT_0 {
			return
		}
		slog.Info("installer asked the app to quit")
		if err := a.Quit(); err != nil {
			slog.Error("failed to quit on installer request", "error", err)
		}
	}()
}

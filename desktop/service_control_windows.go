package main

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// serviceStopTimeout bounds how long Disconnect waits for the service to stop.
const serviceStopTimeout = 30 * time.Second

// windowsServiceController drives the client service through the Service
// Control Manager with the minimum access rights, so it works unelevated when
// the installer granted interactive users start/stop on the service.
type windowsServiceController struct {
	name string
}

func newServiceController(name string) serviceController {
	return &windowsServiceController{name: name}
}

// open opens the service with the requested access. The caller must call the
// returned release function.
func (w *windowsServiceController) open(access uint32) (*mgr.Service, func(), error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, nil, fmt.Errorf("connect to service manager: %w", err)
	}
	name, err := windows.UTF16PtrFromString(w.name)
	if err != nil {
		windows.CloseServiceHandle(scm) //nolint:errcheck,gosec // best-effort handle release
		return nil, nil, fmt.Errorf("encode service name: %w", err)
	}
	h, err := windows.OpenService(scm, name, access)
	if err != nil {
		windows.CloseServiceHandle(scm) //nolint:errcheck,gosec // best-effort handle release
		return nil, nil, fmt.Errorf("open service %s: %w", w.name, err)
	}
	s := &mgr.Service{Name: w.name, Handle: h}
	release := func() {
		s.Close()                       //nolint:errcheck,gosec // best-effort handle release
		windows.CloseServiceHandle(scm) //nolint:errcheck,gosec // best-effort handle release
	}
	return s, release, nil
}

func (w *windowsServiceController) Installed() bool {
	_, release, err := w.open(windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	release()
	return true
}

func (w *windowsServiceController) state() (svc.State, error) {
	s, release, err := w.open(windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer release()
	status, err := s.Query()
	if err != nil {
		return 0, fmt.Errorf("query service %s: %w", w.name, err)
	}
	return status.State, nil
}

func (w *windowsServiceController) Running() (bool, error) {
	st, err := w.state()
	if err != nil {
		return false, err
	}
	return st == svc.Running, nil
}

func (w *windowsServiceController) Start() error {
	st, err := w.state()
	if err != nil {
		return err
	}
	if st != svc.Running && st != svc.StartPending {
		s, release, err := w.open(windows.SERVICE_START)
		if err != nil {
			return fmt.Errorf("%w (reinstall Bifrost so signed-in users may start the service, or start it as Administrator)", err)
		}
		err = s.Start()
		release()
		if err != nil {
			return fmt.Errorf("start service %s: %w", w.name, err)
		}
	}
	if err := waitFor(serviceStartTimeout, func() (bool, error) {
		st, err := w.state()
		return st == svc.Running, err
	}); err != nil {
		return fmt.Errorf("service %s did not start: %w", w.name, err)
	}
	return nil
}

func (w *windowsServiceController) Stop() error {
	st, err := w.state()
	if err != nil {
		return err
	}
	if st != svc.Stopped && st != svc.StopPending {
		s, release, err := w.open(windows.SERVICE_STOP)
		if err != nil {
			return fmt.Errorf("%w (reinstall Bifrost so signed-in users may stop the service, or stop it as Administrator)", err)
		}
		_, err = s.Control(svc.Stop)
		release()
		if err != nil {
			return fmt.Errorf("stop service %s: %w", w.name, err)
		}
	}
	if err := waitFor(serviceStopTimeout, func() (bool, error) {
		st, err := w.state()
		return st == svc.Stopped, err
	}); err != nil {
		return fmt.Errorf("service %s did not stop: %w", w.name, err)
	}
	return nil
}

func (w *windowsServiceController) ConfigPath() string {
	s, release, err := w.open(windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return ""
	}
	defer release()
	cfg, err := s.Config()
	if err != nil {
		return ""
	}
	return configFlagFromCommandLine(cfg.BinaryPathName)
}

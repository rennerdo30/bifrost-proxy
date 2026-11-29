//go:build windows

package service

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	// windowsStopTimeout bounds how long uninstall waits for the service to
	// reach the stopped state before deleting it.
	windowsStopTimeout = 60 * time.Second

	// windowsStopPollInterval is how often uninstall re-queries the state.
	windowsStopPollInterval = 250 * time.Millisecond
)

// installWindowsService registers the service with the Service Control
// Manager: automatic (delayed) start, restart on failure, and optionally a
// DACL that lets interactive users start and stop it.
func installWindowsService(cfg Config) error {
	spec := windowsSpec(cfg)

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect() //nolint:errcheck // best-effort handle release

	if existing, openErr := m.OpenService(spec.Name); openErr == nil {
		existing.Close() //nolint:errcheck,gosec // best-effort handle release
		return fmt.Errorf("service %s is already installed", spec.Name)
	}

	s, err := m.CreateService(spec.Name, spec.BinaryPath, mgr.Config{
		DisplayName:      spec.DisplayName,
		Description:      spec.Description,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: spec.DelayedStart,
		ErrorControl:     mgr.ErrorNormal,
	}, spec.Args...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close() //nolint:errcheck // best-effort handle release

	actions := make([]mgr.RecoveryAction, 0, len(spec.RecoveryDelays))
	for _, d := range spec.RecoveryDelays {
		actions = append(actions, mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: d})
	}
	if err := s.SetRecoveryActions(actions, uint32(spec.ResetPeriod/time.Second)); err != nil {
		return rollbackCreate(s, fmt.Errorf("set recovery actions: %w", err))
	}
	// Also restart when the process exits with an error code rather than
	// crashing, e.g. a failed start after a config edit.
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return rollbackCreate(s, fmt.Errorf("enable recovery on non-crash failures: %w", err))
	}

	if spec.SDDL != "" {
		if err := setServiceDACL(s.Handle, spec.SDDL); err != nil {
			return rollbackCreate(s, err)
		}
	}

	slog.Info("service installed", "name", spec.Name, "user_control", spec.SDDL != "")
	return nil
}

// rollbackCreate deletes a half-configured service so a retry starts clean.
func rollbackCreate(s *mgr.Service, cause error) error {
	if err := s.Delete(); err != nil {
		return errors.Join(cause, fmt.Errorf("roll back service creation: %w", err))
	}
	return cause
}

// setServiceDACL replaces the service's DACL with the one in sddl.
func setServiceDACL(handle windows.Handle, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse service security descriptor: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read service DACL: %w", err)
	}
	if err := windows.SetSecurityInfo(handle, windows.SE_SERVICE,
		windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("set service DACL: %w", err)
	}
	return nil
}

// uninstallWindowsService stops the service, waits for it to stop, and
// deletes it.
func uninstallWindowsService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect() //nolint:errcheck // best-effort handle release

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("open service %s: %w", name, err)
	}
	defer s.Close() //nolint:errcheck // best-effort handle release

	if err := stopAndWait(s); err != nil {
		slog.Warn("service did not stop cleanly before deletion", "name", name, "error", err)
	}

	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service: %w", err)
	}
	slog.Info("service uninstalled", "name", name)
	return nil
}

// stopAndWait requests a stop and polls until the service reports stopped.
func stopAndWait(s *mgr.Service) error {
	status, err := s.Query()
	if err != nil {
		return fmt.Errorf("query service: %w", err)
	}
	if status.State == svc.Stopped {
		return nil
	}
	if status.State != svc.StopPending {
		if _, ctlErr := s.Control(svc.Stop); ctlErr != nil {
			return fmt.Errorf("stop service: %w", ctlErr)
		}
	}
	deadline := time.Now().Add(windowsStopTimeout)
	for time.Now().Before(deadline) {
		status, err = s.Query()
		if err != nil {
			return fmt.Errorf("query service: %w", err)
		}
		if status.State == svc.Stopped {
			return nil
		}
		time.Sleep(windowsStopPollInterval)
	}
	return fmt.Errorf("service still in state %d after %s", status.State, windowsStopTimeout)
}

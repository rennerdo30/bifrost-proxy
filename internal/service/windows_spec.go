package service

import "time"

// Windows service registration policy. Kept free of Windows-only types so the
// policy itself is testable on every platform; install_windows.go maps it onto
// golang.org/x/sys/windows/svc/mgr.

const (
	// windowsRecoveryResetPeriod is how long the service must run without a
	// failure before the Service Control Manager resets its failure count.
	windowsRecoveryResetPeriod = 24 * time.Hour

	// windowsStopTimeout bounds how long uninstall waits for the service to
	// reach the stopped state before deleting it.
	windowsStopTimeout = 30 * time.Second

	// windowsStopPollInterval is how often uninstall re-queries the state.
	windowsStopPollInterval = 250 * time.Millisecond

	// windowsDefaultSDDL is the Windows default service DACL: SYSTEM and
	// Administrators manage the service, interactive and service users may
	// only query it.
	windowsDefaultSDDL = "D:" +
		"(A;;CCLCSWRPWPDTLOCRRC;;;SY)" +
		"(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)" +
		"(A;;CCLCSWLOCRRC;;;IU)" +
		"(A;;CCLCSWLOCRRC;;;SU)"

	// windowsUserControlSDDL extends the default DACL so interactive users
	// (IU) may also start (RP) and stop (WP) the service. The desktop GUI
	// uses this to connect and disconnect a client service without elevation.
	windowsUserControlSDDL = "D:" +
		"(A;;CCLCSWRPWPDTLOCRRC;;;SY)" +
		"(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)" +
		"(A;;CCLCSWRPWPLOCRRC;;;IU)" +
		"(A;;CCLCSWLOCRRC;;;SU)"
)

// windowsRecoveryDelays are the restart delays after the first, second and
// subsequent failures.
var windowsRecoveryDelays = []time.Duration{
	5 * time.Second,
	15 * time.Second,
	60 * time.Second,
}

// windowsServiceSpec is everything install needs besides the SCM handle.
type windowsServiceSpec struct {
	Name           string
	DisplayName    string
	Description    string
	BinaryPath     string
	Args           []string
	DelayedStart   bool
	RecoveryDelays []time.Duration
	ResetPeriod    time.Duration
	SDDL           string // empty keeps the Windows default DACL
}

// windowsSpec derives the registration from the manager config. The service
// starts automatically but delayed, so it does not compete with logon, and is
// restarted by the SCM when it fails.
func windowsSpec(cfg Config) windowsServiceSpec {
	spec := windowsServiceSpec{
		Name:           cfg.Name,
		DisplayName:    cfg.Description,
		Description:    cfg.Description,
		BinaryPath:     cfg.BinaryPath,
		Args:           []string{"-c", cfg.ConfigPath},
		DelayedStart:   true,
		RecoveryDelays: windowsRecoveryDelays,
		ResetPeriod:    windowsRecoveryResetPeriod,
	}
	if cfg.AllowUserControl {
		spec.SDDL = windowsUserControlSDDL
	}
	return spec
}

package service

import (
	"strings"
	"testing"
	"time"
)

func TestWindowsSpecDefaults(t *testing.T) {
	cfg := Config{
		Name:        "bifrost-client",
		Description: "Bifrost Proxy Client",
		BinaryPath:  `C:\Program Files\Bifrost\bifrost-client.exe`,
		ConfigPath:  `C:\ProgramData\Bifrost\client.yaml`,
	}
	spec := windowsSpec(cfg)

	if spec.Name != cfg.Name || spec.BinaryPath != cfg.BinaryPath {
		t.Fatalf("spec name/path = %q/%q", spec.Name, spec.BinaryPath)
	}
	if got := strings.Join(spec.Args, " "); got != `-c C:\ProgramData\Bifrost\client.yaml` {
		t.Errorf("args = %q", got)
	}
	if !spec.DelayedStart {
		t.Error("service should use delayed automatic start")
	}
	if len(spec.RecoveryDelays) != 3 || spec.RecoveryDelays[0] != 5*time.Second {
		t.Errorf("recovery delays = %v", spec.RecoveryDelays)
	}
	if spec.ResetPeriod != 24*time.Hour {
		t.Errorf("reset period = %v", spec.ResetPeriod)
	}
	if spec.SDDL != "" {
		t.Errorf("default install must keep the Windows default DACL, got %q", spec.SDDL)
	}
}

func TestWindowsSpecUserControl(t *testing.T) {
	spec := windowsSpec(Config{Name: "bifrost-client", AllowUserControl: true})
	if spec.SDDL != windowsUserControlSDDL {
		t.Fatalf("SDDL = %q, want the user-control DACL", spec.SDDL)
	}
	// Interactive users gain start (RP) and stop (WP); nothing else changes.
	if !strings.Contains(spec.SDDL, "(A;;CCLCSWRPWPLOCRRC;;;IU)") {
		t.Error("interactive users must be granted start and stop")
	}
	if strings.Count(spec.SDDL, "(A;;") != strings.Count(windowsDefaultSDDL, "(A;;") {
		t.Error("user-control DACL must have the same entries as the default")
	}
	if strings.Contains(spec.SDDL, ";;;WD)") || strings.Contains(spec.SDDL, ";;;AU)") {
		t.Error("user-control DACL must not grant Everyone or Authenticated Users")
	}
}

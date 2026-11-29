//go:build !windows

package service

import "errors"

// errWindowsOnly is returned by the Windows service functions on other
// platforms. Install and Uninstall dispatch on runtime.GOOS, so they never
// reach these stubs outside tests.
var errWindowsOnly = errors.New("windows service management is only available on Windows")

func installWindowsService(Config) error { return errWindowsOnly }

func uninstallWindowsService(string) error { return errWindowsOnly }

package main

import (
	"errors"
	"strings"
	"time"
)

// clientServiceName is the name `bifrost-client service install` and the
// Windows installer register the client service under.
const clientServiceName = "bifrost-client"

const (
	// serviceStartTimeout bounds how long Connect waits for the service to
	// report running.
	serviceStartTimeout = 20 * time.Second
	// serviceStopTimeout bounds how long Disconnect waits for it to stop.
	serviceStopTimeout = 30 * time.Second
	// servicePollInterval is how often the state is re-queried while waiting.
	servicePollInterval = 250 * time.Millisecond
)

// errServiceUnsupported is returned by the controller on platforms without
// service-mode support.
var errServiceUnsupported = errors.New("controlling the client service is not supported on this platform")

// serviceController starts, stops and inspects the installed client service.
// The GUI switches to service mode when Installed reports true.
type serviceController interface {
	// Installed reports whether the client service exists.
	Installed() bool
	// Running reports whether the service is currently running.
	Running() (bool, error)
	// Start starts the service and waits until it runs.
	Start() error
	// Stop stops the service and waits until it has stopped.
	Stop() error
	// ConfigPath returns the config file the service was registered with,
	// or "" when it cannot be determined.
	ConfigPath() string
}

// configFlagFromCommandLine extracts the value of -c/--config from a service
// command line such as `"C:\Program Files\Bifrost\bifrost-client.exe" -c
// "C:\ProgramData\Bifrost\client.yaml"`. Arguments may be double-quoted.
func configFlagFromCommandLine(cmdline string) string {
	args := splitCommandLine(cmdline)
	for i, arg := range args {
		switch {
		case (arg == "-c" || arg == "--config") && i+1 < len(args):
			return args[i+1]
		case strings.HasPrefix(arg, "--config="):
			return strings.TrimPrefix(arg, "--config=")
		case strings.HasPrefix(arg, "-c="):
			return strings.TrimPrefix(arg, "-c=")
		}
	}
	return ""
}

// splitCommandLine splits on unquoted whitespace and strips double quotes.
// It is deliberately simpler than the full Windows rules: service command
// lines written by the installer only quote whole arguments.
func splitCommandLine(cmdline string) []string {
	var args []string
	var cur strings.Builder
	inQuotes, inArg := false, false
	for _, r := range cmdline {
		switch {
		case r == '"':
			inQuotes = !inQuotes
			inArg = true
		case (r == ' ' || r == '\t') && !inQuotes:
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		default:
			cur.WriteRune(r)
			inArg = true
		}
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args
}

// waitFor polls cond until it reports true, returns an error, or the timeout
// passes.
func waitFor(timeout time.Duration, cond func() (bool, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		ok, err := cond()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out")
		}
		time.Sleep(servicePollInterval)
	}
}

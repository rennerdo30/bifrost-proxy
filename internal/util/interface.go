package util

import (
	"fmt"
	"net"
	"runtime"
	"syscall"
)

// InterfaceBindingSupported reports whether the platform can restrict an
// outbound TCP socket to one network interface.
func InterfaceBindingSupported() bool {
	return runtime.GOOS == "windows" || runtime.GOOS == "darwin" || runtime.GOOS == "linux"
}

// BindNetworkInterface returns a net.Dialer.Control callback. Resolve the
// interface on each dial so reconnects can use an adapter after it reappears.
// An empty name leaves routing to the operating system.
func BindNetworkInterface(name string) func(string, string, syscall.RawConn) error {
	if name == "" {
		return nil
	}
	return func(network, _ string, raw syscall.RawConn) error {
		if !InterfaceBindingSupported() {
			return fmt.Errorf("outbound interface selection is not supported on %s", runtime.GOOS)
		}
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return fmt.Errorf("find upstream interface %q: %w", name, err)
		}
		if iface.Flags&net.FlagUp == 0 {
			return fmt.Errorf("upstream interface %q is down", name)
		}
		var bindErr error
		if err = raw.Control(func(fd uintptr) {
			bindErr = bindInterfaceSocket(fd, network, iface)
		}); err != nil {
			return fmt.Errorf("access upstream socket: %w", err)
		}
		if bindErr != nil {
			return fmt.Errorf("bind upstream socket to interface %q: %w", name, bindErr)
		}
		return nil
	}
}

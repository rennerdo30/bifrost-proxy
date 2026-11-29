package util

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func bindInterfaceSocket(fd uintptr, network string, iface *net.Interface) error {
	switch network {
	case "tcp4":
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
	case "tcp6":
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, iface.Index)
	default:
		return fmt.Errorf("unexpected socket network %q", network)
	}
}

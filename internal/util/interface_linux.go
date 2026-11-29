package util

import (
	"net"

	"golang.org/x/sys/unix"
)

func bindInterfaceSocket(fd uintptr, _ string, iface *net.Interface) error {
	return unix.BindToDevice(int(fd), iface.Name)
}

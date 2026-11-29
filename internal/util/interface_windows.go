package util

import (
	"errors"
	"fmt"
	"math/bits"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Winsock uses option 31 for IP_UNICAST_IF and IPV6_UNICAST_IF.
const unicastInterfaceOption = 31

func bindInterfaceSocket(fd uintptr, network string, iface *net.Interface) error {
	switch network {
	case "tcp4", "tcp6":
	default:
		return fmt.Errorf("unexpected socket network %q", network)
	}

	// Go's net.Interface only reports one index. Winsock can use different
	// indexes for IPv4 and IPv6 on the same adapter.
	index, err := windowsUnicastIndex(iface.Name, network)
	if err != nil {
		return err
	}
	if network == "tcp4" {
		// IP_UNICAST_IF takes a DWORD in network byte order.
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, unicastInterfaceOption, int(bits.ReverseBytes32(index)))
	}
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, unicastInterfaceOption, int(index))
}

func windowsUnicastIndex(name, network string) (uint32, error) {
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST |
		windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER

	// Windows recommends a 15 KiB buffer. Retry if interfaces changed and the
	// IP Helper API asks for more room.
	size := uint32(15 * 1024)
	for range 3 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])) //nolint:gosec // Windows fills caller-owned IP_ADAPTER_ADDRESSES storage
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) && size > uint32(len(buf)) {
			continue
		}
		if err != nil {
			return 0, err
		}
		for adapter := first; adapter != nil; adapter = adapter.Next {
			if windows.UTF16PtrToString(adapter.FriendlyName) == name {
				index := adapter.IfIndex
				if network == "tcp6" {
					index = adapter.Ipv6IfIndex
				}
				if index == 0 {
					return 0, fmt.Errorf("interface has no address-family index for %s", network)
				}
				return index, nil
			}
		}
		return 0, fmt.Errorf("interface disappeared before binding")
	}
	return 0, fmt.Errorf("interface list changed while reading adapter indexes")
}

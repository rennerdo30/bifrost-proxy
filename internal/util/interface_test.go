package util

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBindNetworkInterfaceLoopback(t *testing.T) {
	if !InterfaceBindingSupported() {
		t.Skip("socket interface binding is unavailable on this platform")
	}
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	var loopback string
	for _, iface := range interfaces {
		if iface.Flags&(net.FlagLoopback|net.FlagUp) == net.FlagLoopback|net.FlagUp {
			loopback = iface.Name
			break
		}
	}
	require.NotEmpty(t, loopback)

	for _, tc := range []struct{ network, address string }{
		{"tcp4", "127.0.0.1:0"},
		{"tcp6", "[::1]:0"},
	} {
		t.Run(tc.network, func(t *testing.T) {
			listener, err := net.Listen(tc.network, tc.address)
			if tc.network == "tcp6" && err != nil {
				t.Skipf("IPv6 loopback is unavailable: %v", err)
			}
			require.NoError(t, err)
			t.Cleanup(func() { listener.Close() })
			dialer := net.Dialer{Timeout: 3 * time.Second, Control: BindNetworkInterface(loopback)}
			conn, err := dialer.DialContext(t.Context(), tc.network, listener.Addr().String())
			require.NoError(t, err)
			require.NoError(t, conn.Close())
		})
	}
}

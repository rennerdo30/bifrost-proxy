package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/rennerdo30/bifrost-proxy/internal/backend"
)

func TestHTTPDomainBlocklistRejectsBeforeRouting(t *testing.T) {
	for _, req := range []string{
		"GET http://tracker.example:80/ HTTP/1.1\r\nHost: tracker.example\r\n\r\n",
		"CONNECT tracker.example:443 HTTP/1.1\r\nHost: tracker.example:443\r\n\r\n",
	} {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })
		require.NoError(t, client.SetDeadline(time.Now().Add(3*time.Second)))
		handler := NewHTTPHandler(HTTPHandlerConfig{
			BlockDomain: func(domain string) bool { return domain == "tracker.example" },
			GetBackend: func(_, _ string) backend.Backend {
				t.Error("blocked destination reached backend selection")
				return nil
			},
		})
		go func() {
			defer server.Close()
			handler.ServeConn(context.Background(), server)
		}()
		_, err := io.WriteString(client, req)
		require.NoError(t, err)
		res, err := http.ReadResponse(bufio.NewReader(client), nil)
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, res.StatusCode)
		require.NoError(t, res.Body.Close())
	}
}

func TestSOCKS5DomainBlocklistRejectsBeforeRouting(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.SetDeadline(time.Now().Add(3*time.Second)))
	handler := NewSOCKS5Handler(SOCKS5HandlerConfig{
		BlockDomain: func(domain string) bool { return domain == "tracker.example" },
		GetBackend: func(_, _ string) backend.Backend {
			t.Error("blocked destination reached backend selection")
			return nil
		},
	})
	go func() {
		defer server.Close()
		handler.ServeConn(context.Background(), server)
	}()
	_, err := client.Write([]byte{socks5Version, 1, socks5AuthNone})
	require.NoError(t, err)
	method := make([]byte, 2)
	_, err = io.ReadFull(client, method)
	require.NoError(t, err)
	require.Equal(t, []byte{socks5Version, socks5AuthNone}, method)

	domain := "tracker.example"
	req := []byte{socks5Version, socks5CmdConnect, 0, socks5AddrDomain, byte(len(domain))}
	req = append(req, domain...)
	req = append(req, 0, 80)
	_, err = client.Write(req)
	require.NoError(t, err)
	reply := make([]byte, 10)
	_, err = io.ReadFull(client, reply)
	require.NoError(t, err)
	assert.Equal(t, socks5ReplyConnNotAllowed, reply[1])
}

package client

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/rennerdo30/bifrost-proxy/internal/config"
	"github.com/rennerdo30/bifrost-proxy/internal/util"
)

// TestUpdateConfig_AppliesServersInMemory: a "servers" update must change the
// live list served by GET /api/v1/servers, not only the YAML on disk.
func TestUpdateConfig_AppliesServersInMemory(t *testing.T) {
	c := newTestClient(t)

	err := c.updateConfig(map[string]interface{}{
		"servers": []interface{}{
			map[string]interface{}{"name": "Primary", "address": "a.example:7080", "protocol": "http", "is_default": true},
			map[string]interface{}{"name": "Backup", "address": "b.example:1080", "protocol": "socks5"},
		},
	})
	require.NoError(t, err)

	require.Len(t, c.config.Servers, 2)
	assert.Equal(t, "Primary", c.config.Servers[0].Name)
	assert.True(t, c.config.Servers[0].IsDefault)
	assert.Equal(t, "socks5", c.config.Servers[1].Protocol)
}

// TestUpdateConfig_RejectsInvalidServersAtomically: a malformed list rejects
// the update before any other field is applied.
func TestUpdateConfig_RejectsInvalidServersAtomically(t *testing.T) {
	c := newTestClient(t)
	before := c.config.Server.Address

	err := c.updateConfig(map[string]interface{}{
		"server":  map[string]interface{}{"address": "changed.example:1"},
		"servers": []interface{}{map[string]interface{}{"name": "", "address": "x:1"}},
	})
	require.Error(t, err)
	assert.Equal(t, before, c.config.Server.Address, "server must not change when servers is invalid")
}

func TestParseServersUpdate_RejectsNonList(t *testing.T) {
	_, err := parseServersUpdate("not a list")
	require.Error(t, err)
}

func TestParseServersUpdate_ValidatesLikeLoad(t *testing.T) {
	for name, payload := range map[string][]interface{}{
		"no port":      {map[string]interface{}{"name": "A", "address": "myproxy"}},
		"bad protocol": {map[string]interface{}{"name": "A", "address": "a:1", "protocol": "ftp"}},
		"duplicate": {
			map[string]interface{}{"name": "A", "address": "a:1"},
			map[string]interface{}{"name": "A", "address": "b:1"},
		},
	} {
		if _, err := parseServersUpdate(payload); err == nil {
			t.Errorf("%s: parseServersUpdate accepted an invalid list", name)
		}
	}
}

func TestUpdateConfig_RejectsInvalidServerAddress(t *testing.T) {
	c := newTestClient(t)
	err := c.updateConfig(map[string]interface{}{"server": map[string]interface{}{"address": "no-port"}})
	require.Error(t, err)
}

func TestUpstreamInterfacePersistsAndDoesNotFallBack(t *testing.T) {
	if !util.InterfaceBindingSupported() {
		t.Skip("socket interface binding is unavailable on this platform")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	c := newTestClient(t)
	c.config.Server.Address = listener.Addr().String()
	c.applyServerConn()
	path := filepath.Join(t.TempDir(), "client.yaml")
	require.NoError(t, config.Save(path, c.config))
	c.SetConfigPath(path)
	require.True(t, c.ServerConnected(context.Background()))

	const missing = "bifrost-test-interface-does-not-exist"
	require.NoError(t, c.updateConfig(map[string]interface{}{"server": map[string]interface{}{"interface": missing}}))
	upstream, err := c.serverConn.probe(context.Background())
	require.ErrorContains(t, err, missing)
	require.Equal(t, missing, upstream.Interface)
	_, err = c.serverConn.connect(context.Background(), "example.com:443")
	require.ErrorContains(t, err, missing)

	var saved config.ClientConfig
	require.NoError(t, config.LoadAndValidate(path, &saved))
	require.Equal(t, missing, saved.Server.Interface)

	// A failed save must leave the selected interface active.
	c.SetConfigPath(t.TempDir())
	require.Error(t, c.updateConfig(map[string]interface{}{"server": map[string]interface{}{"interface": ""}}))
	require.False(t, c.ServerConnected(context.Background()))

	c.SetConfigPath(path)
	require.NoError(t, c.updateConfig(map[string]interface{}{"server": map[string]interface{}{"interface": ""}}))
	require.True(t, c.ServerConnected(context.Background()))
}

// TestUpdateConfig_AllowedConfigUpdates: with an allowlist, keys outside it
// (such as logging, whose output path SYSTEM would write) are refused before
// anything changes, and route edits count as "routes".
func TestUpdateConfig_AllowedConfigUpdates(t *testing.T) {
	c := newTestClient(t)
	c.config.API.AllowedConfigUpdates = []string{"servers", "server", "routes"}
	before := c.config.Logging.Output

	err := c.updateConfig(map[string]interface{}{
		"logging": map[string]interface{}{"output": `C:\Windows\System32\evil.log`},
	})
	require.Error(t, err)
	assert.Equal(t, before, c.config.Logging.Output)

	require.Error(t, c.updateConfig(map[string]interface{}{"api": map[string]interface{}{"allowed_config_updates": []interface{}{}}}),
		"the allowlist itself must not be changeable through the API")

	require.NoError(t, c.updateConfig(map[string]interface{}{
		"server": map[string]interface{}{"address": "ok.example:7080"},
	}))
	assert.NoError(t, checkAllowedUpdateKeys(map[string]interface{}{"_add_route": nil}, []string{"routes"}))
	assert.NoError(t, checkAllowedUpdateKeys(map[string]interface{}{"logging": nil}, nil), "empty allowlist permits all")
}

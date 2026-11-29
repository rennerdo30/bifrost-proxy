package client

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

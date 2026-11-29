package client

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apiclient "github.com/rennerdo30/bifrost-proxy/internal/api/client"
	"github.com/rennerdo30/bifrost-proxy/internal/config"
	"github.com/rennerdo30/bifrost-proxy/internal/router"
)

func TestParseRouteUpdate(t *testing.T) {
	route, err := parseRouteUpdate(map[string]interface{}{
		"name":     "example",
		"domains":  []interface{}{"example.com", "*.example.com"},
		"action":   "direct",
		"priority": float64(5),
	})
	require.NoError(t, err)
	assert.Equal(t, "example", route.Name)
	assert.Equal(t, "direct", route.Action)
	assert.Equal(t, 5, route.Priority)
	assert.Equal(t, []string{"example.com", "*.example.com"}, route.Domains)
}

func TestParseRouteUpdate_DefaultsAction(t *testing.T) {
	route, err := parseRouteUpdate(map[string]interface{}{
		"name":    "example",
		"domains": []interface{}{"example.com"},
	})
	require.NoError(t, err)
	assert.Equal(t, "server", route.Action)
}

func TestParseRouteUpdate_NoDomains(t *testing.T) {
	_, err := parseRouteUpdate(map[string]interface{}{
		"name":    "example",
		"domains": []interface{}{},
	})
	assert.Error(t, err)
}

func TestParseRouteUpdate_InvalidPayload(t *testing.T) {
	_, err := parseRouteUpdate("not-a-map")
	assert.Error(t, err)
}

func TestRouteAPIEditPreservesRuleOnFailure(t *testing.T) {
	c := newTestClient(t)
	c.config.API.AllowedConfigUpdates = []string{"routes"}
	path := filepath.Join(t.TempDir(), "client.yaml")
	require.NoError(t, config.Save(path, c.config))
	c.SetConfigPath(path)
	api := apiclient.New(apiclient.Config{
		Router:        c.router,
		ConfigGetter:  func() interface{} { return c.Config() },
		ConfigUpdater: c.updateConfig,
	})
	handler := api.HandlerWithUI()

	send := func(method, endpoint, body string, expected int) {
		t.Helper()
		req := httptest.NewRequest(method, endpoint, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		require.Equal(t, expected, res.Code, res.Body.String())
	}

	send(http.MethodPost, "/api/v1/routes",
		`{"name":"work","domains":["old.example"],"action":"direct","priority":80}`, http.StatusCreated)
	require.Equal(t, router.ActionDirect, c.router.Match("old.example"))

	// A directory cannot receive configuration writes. The active router must
	// keep the original rule when the edit fails to save.
	c.SetConfigPath(t.TempDir())
	send(http.MethodPut, "/api/v1/routes/work",
		`{"name":"office","domains":["new.example"],"action":"direct","priority":90}`, http.StatusInternalServerError)
	require.Equal(t, router.ActionDirect, c.router.Match("old.example"))
	require.Equal(t, router.ActionServer, c.router.Match("new.example"))
	require.Equal(t, "work", c.config.Routes[0].Name)

	c.SetConfigPath(path)
	send(http.MethodPut, "/api/v1/routes/work",
		`{"name":"work","domains":["new.example"],"action":"direct","priority":90}`, http.StatusOK)
	require.Equal(t, router.ActionServer, c.router.Match("old.example"))
	require.Equal(t, router.ActionDirect, c.router.Match("new.example"))

	var saved config.ClientConfig
	require.NoError(t, config.LoadAndValidate(path, &saved))
	require.Equal(t, c.config.Routes, saved.Routes)
	send(http.MethodDelete, "/api/v1/routes/work", "", http.StatusOK)
	require.Empty(t, c.config.Routes)
	require.Equal(t, router.ActionServer, c.router.Match("new.example"))
}

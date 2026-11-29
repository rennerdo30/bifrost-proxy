package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rennerdo30/bifrost-proxy/internal/config"
)

const (
	// remoteRequestTimeout bounds one call to the service's local API. The
	// frontend polls status, so calls must fail fast.
	remoteRequestTimeout = 5 * time.Second
	// remoteErrorBodyLimit caps how much of an error response is quoted.
	remoteErrorBodyLimit = 512
	// remoteResponseLimit caps a decoded JSON response.
	remoteResponseLimit = 4 << 20
)

// remoteClient talks to the client service's local REST API (the same API the
// web dashboard and the mobile app use).
type remoteClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newRemoteClient(listen, token string) *remoteClient {
	return &remoteClient{
		baseURL: "http://" + listen + "/api/v1",
		token:   token,
		http:    &http.Client{Timeout: remoteRequestTimeout},
	}
}

// do sends a request and decodes a JSON response into out (if non-nil).
func (r *remoteClient) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.baseURL+path, reader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	// The API rejects state-changing requests without this header (CSRF guard).
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}

	resp, err := r.http.Do(req)
	if err != nil {
		return fmt.Errorf("bifrost service API unreachable: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, remoteErrorBodyLimit)) //nolint:errcheck // best-effort detail
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, remoteResponseLimit)).Decode(out); err != nil {
		return fmt.Errorf("decode %s response: %w", path, err)
	}
	return nil
}

// Status returns GET /status, which has the same shape as StatusResponse.
func (r *remoteClient) Status(ctx context.Context) (*StatusResponse, error) {
	var st StatusResponse
	if err := r.do(ctx, http.MethodGet, "/status", nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// Config returns the service's live client configuration.
func (r *remoteClient) Config(ctx context.Context) (*config.ClientConfig, error) {
	var cfg config.ClientConfig
	if err := r.do(ctx, http.MethodGet, "/config", nil, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// UpdateConfig applies and persists a partial config update.
func (r *remoteClient) UpdateConfig(ctx context.Context, updates map[string]any) error {
	return r.do(ctx, http.MethodPut, "/config", updates, nil)
}

// SelectServer switches the live upstream to the named server.
func (r *remoteClient) SelectServer(ctx context.Context, name string) error {
	return r.do(ctx, http.MethodPost, "/server/select", map[string]string{"server": name}, nil)
}

// SetVPN enables or disables VPN mode.
func (r *remoteClient) SetVPN(ctx context.Context, enabled bool) error {
	path := "/vpn/disable"
	if enabled {
		path = "/vpn/enable"
	}
	return r.do(ctx, http.MethodPost, path, nil, nil)
}

// serverConfigUpdates is the PUT /config payload for server edits: the named
// servers and the active upstream. The installer's api.allowed_config_updates
// permits exactly these (plus routes).
func serverConfigUpdates(cfg *config.ClientConfig) map[string]any {
	servers := make([]map[string]any, 0, len(cfg.Servers))
	for _, s := range cfg.Servers {
		servers = append(servers, map[string]any{
			"name":       s.Name,
			"address":    s.Address,
			"protocol":   s.Protocol,
			"username":   s.Username,
			"password":   s.Password,
			"is_default": s.IsDefault,
		})
	}
	updates := activeServerUpdates(cfg)
	updates["servers"] = servers
	return updates
}

// activeServerUpdates is the PUT /config payload for an upstream-only edit.
func activeServerUpdates(cfg *config.ClientConfig) map[string]any {
	return map[string]any{
		"server": map[string]any{
			"address":  cfg.Server.Address,
			"protocol": cfg.Server.Protocol,
			"username": cfg.Server.Username,
			"password": cfg.Server.Password,
		},
	}
}

// proxyConfigUpdates is the PUT /config payload for the proxy settings form:
// the active upstream and the local listeners. An installed service refuses
// the proxy key unless the administrator allowed it.
func proxyConfigUpdates(cfg *config.ClientConfig) map[string]any {
	updates := activeServerUpdates(cfg)
	updates["proxy"] = map[string]any{
		"http":   map[string]any{"listen": cfg.Proxy.HTTP.Listen},
		"socks5": map[string]any{"listen": cfg.Proxy.SOCKS5.Listen},
	}
	return updates
}

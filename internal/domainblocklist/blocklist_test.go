package domainblocklist

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRefreshKeepsLastValidList(t *testing.T) {
	var body atomic.Value
	body.Store("# Entries: 3\ntracker.example\nexcept.example\nxn--bcher-kva.example\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, body.Load().(string))
	}))
	defer server.Close()

	filter := New([]string{"EXCEPT.EXAMPLE."})
	ctx := context.Background()
	assert.False(t, filter.Blocked("tracker.example"), "the first download is pending")
	require.NoError(t, filter.refresh(ctx, server.Client(), server.URL))
	assert.True(t, filter.Blocked("TRACKER.Example."))
	assert.True(t, filter.Blocked("bücher.example"))
	assert.False(t, filter.Blocked("child.tracker.example"))
	assert.False(t, filter.Blocked("except.example"))
	assert.False(t, filter.Blocked("192.0.2.1"))

	body.Store("# Entries: 2\nreplacement.example\n")
	require.ErrorContains(t, filter.refresh(ctx, server.Client(), server.URL), "expected 2 unique domains, got 1")
	assert.True(t, filter.Blocked("tracker.example"))
	assert.False(t, filter.Blocked("replacement.example"))

	body.Store("# Entries: 1\nreplacement.example\n")
	require.NoError(t, filter.refresh(ctx, server.Client(), server.URL))
	assert.False(t, filter.Blocked("tracker.example"))
	assert.True(t, filter.Blocked("replacement.example"))
}

func TestParseRejectsInvalidFeeds(t *testing.T) {
	for name, body := range map[string]string{
		"invalid domain": "# Entries: 1\nhttps://tracker.example\n",
		"empty":          "# Entries: 0\n",
		"duplicate":      "# Entries: 2\ntracker.example\nTRACKER.EXAMPLE\n",
		"oversized":      strings.Repeat("# comment\n", 1+maxFeedBytes/10),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(strings.NewReader(body))
			assert.Error(t, err)
		})
	}
}

func TestAllowlistValidation(t *testing.T) {
	require.NoError(t, (Config{Allowlist: []string{"bücher.example", "EXAMPLE.COM."}}).Validate())
	for _, invalid := range []string{"", "https://example.com", "*.example.com", "192.0.2.1", "example.com:443"} {
		require.Error(t, (Config{Allowlist: []string{invalid}}).Validate(), invalid)
	}
}

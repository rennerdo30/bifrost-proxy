// Package domainblocklist maintains the built-in destination domain filter.
package domainblocklist

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"
)

const (
	feedURL         = "https://raw.githubusercontent.com/rennerdo30/dns-blocklist/lists/domains-lite.txt"
	refreshInterval = 6 * time.Hour
	retryInterval   = 5 * time.Minute
	requestTimeout  = 20 * time.Second
	maxFeedBytes    = 4 << 20
	maxDomainLength = 253
)

var domainLabel = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$`)

// Config enables the built-in feed and specifies exact domains to exempt.
type Config struct {
	Enabled   bool     `yaml:"enabled" json:"enabled"`
	Allowlist []string `yaml:"allowlist,omitempty" json:"allowlist,omitempty"`
}

// Validate checks the optional domain exceptions.
func (c Config) Validate() error {
	for _, domain := range c.Allowlist {
		if !validDomain(normalize(domain)) {
			return fmt.Errorf("domain_blocklist.allowlist: invalid domain %q", domain)
		}
	}
	return nil
}

type domainSet map[string]struct{}

// Filter checks an immutable, atomically replaced snapshot of the feed.
type Filter struct {
	allowlist domainSet
	current   atomic.Pointer[domainSet]
}

// New creates a filter with the given domain exceptions.
func New(allowlist []string) *Filter {
	f := &Filter{allowlist: make(domainSet, len(allowlist))}
	for _, domain := range allowlist {
		f.allowlist[normalize(domain)] = struct{}{}
	}
	return f
}

// Blocked reports whether the exact destination name is listed and has no
// local exception. The filter permits requests until the first valid download.
func (f *Filter) Blocked(host string) bool {
	if f == nil {
		return false
	}
	domains := f.snapshot()
	if domains == nil {
		return false
	}
	host = normalize(host)
	if _, allowed := f.allowlist[host]; allowed {
		return false
	}
	_, blocked := domains[host]
	return blocked
}

// Run fetches and refreshes the feed until ctx is canceled.
func (f *Filter) Run(ctx context.Context) {
	client := &http.Client{
		Timeout: requestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			err := f.refresh(ctx, client, feedURL)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				slog.Warn("Domain blocklist refresh failed", "error", err, "active_entries", len(f.snapshot()))
				timer.Reset(retryInterval)
				continue
			}
			slog.Info("Domain blocklist refreshed", "entries", len(f.snapshot()))
			timer.Reset(refreshInterval)
		}
	}
}

func (f *Filter) snapshot() domainSet {
	if domains := f.current.Load(); domains != nil {
		return *domains
	}
	return nil
}

func (f *Filter) refresh(ctx context.Context, client *http.Client, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req) //nolint:gosec // Production requests use a fixed HTTPS feed URL.
	if err != nil {
		return fmt.Errorf("download feed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download feed: HTTP %d", resp.StatusCode)
	}
	domains, err := parse(resp.Body)
	if err != nil {
		return fmt.Errorf("read feed: %w", err)
	}
	f.current.Store(&domains)
	return nil
}

func parse(body io.Reader) (domainSet, error) {
	limited := &io.LimitedReader{R: body, N: maxFeedBytes + 1}
	scanner := bufio.NewScanner(limited)
	entries := 0
	domains := make(domainSet)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if count, ok := strings.CutPrefix(line, "# Entries:"); ok {
			var err error
			entries, err = strconv.Atoi(strings.TrimSpace(count))
			if err != nil || entries <= 0 {
				return nil, fmt.Errorf("invalid entry count")
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		domain := normalize(line)
		if !validDomain(domain) {
			return nil, fmt.Errorf("invalid domain in feed")
		}
		domains[domain] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("feed exceeds %d bytes", maxFeedBytes)
	}
	if entries <= 0 || len(domains) != entries {
		return nil, fmt.Errorf("expected %d unique domains, got %d", entries, len(domains))
	}
	return domains, nil
}

func normalize(host string) string {
	host = strings.TrimSpace(host)
	// A hostname can use up to four UTF-8 bytes per character.
	if len(host) > 4*(maxDomainLength+1) {
		return ""
	}
	ascii, err := idna.ToASCII(strings.ToLower(host))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(ascii, ".")
}

func validDomain(domain string) bool {
	if len(domain) > maxDomainLength || !strings.Contains(domain, ".") {
		return false
	}
	labels := strings.Split(domain, ".")
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return false
	}
	for _, label := range labels {
		if !domainLabel.MatchString(label) {
			return false
		}
	}
	return true
}

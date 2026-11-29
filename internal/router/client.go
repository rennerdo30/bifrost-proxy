package router

import (
	"cmp"
	"fmt"
	"slices"
	"sync"

	"github.com/rennerdo30/bifrost-proxy/internal/config"
	"github.com/rennerdo30/bifrost-proxy/internal/matcher"
)

// ClientAction represents the action to take for a matched route.
type ClientAction string

const (
	// ActionServer routes traffic through the Bifrost server.
	ActionServer ClientAction = "server"
	// ActionDirect connects directly to the target.
	ActionDirect ClientAction = "direct"
)

// ClientRoute represents a client-side routing rule.
type ClientRoute struct {
	Name     string
	Matcher  *matcher.Matcher
	Action   ClientAction
	Priority int
}

// ClientRouter handles routing for the Bifrost client.
type ClientRouter struct {
	mu     sync.RWMutex
	routes []*ClientRoute
}

// NewClientRouter creates a new client router.
func NewClientRouter() *ClientRouter {
	return &ClientRouter{}
}

// LoadRoutes loads routes from configuration.
func (r *ClientRouter) LoadRoutes(routes []config.ClientRouteConfig) error {
	if r == nil {
		return nil
	}
	next := make([]*ClientRoute, 0, len(routes))

	for i, routeCfg := range routes {
		route := &ClientRoute{
			Name:     routeCfg.Name,
			Matcher:  matcher.New(routeCfg.Domains),
			Action:   ClientAction(routeCfg.Action),
			Priority: routeCfg.Priority,
		}

		if len(routeCfg.Domains) == 0 {
			return fmt.Errorf("route %d must have at least one domain", i)
		}

		// Use domains as default name
		if route.Name == "" && len(routeCfg.Domains) > 0 {
			route.Name = routeCfg.Domains[0]
		}

		// Default priority based on order if not specified
		if route.Priority == 0 {
			route.Priority = len(routes) - i
		}

		next = append(next, route)
	}

	slices.SortStableFunc(next, func(a, b *ClientRoute) int {
		return cmp.Compare(b.Priority, a.Priority)
	})
	r.mu.Lock()
	r.routes = next
	r.mu.Unlock()
	return nil
}

// Match finds the action for a given domain.
func (r *ClientRouter) Match(domain string) ClientAction {
	_, action := r.MatchRoute(domain)
	return action
}

// MatchRoute returns the route that matched the domain along with the action to
// take. The route is nil when no rule matched and the default action applies.
//
// Match discards which rule was responsible, which left callers unable to
// explain a routing decision - the route-test endpoint could say "direct" but
// not why.
func (r *ClientRouter) MatchRoute(domain string) (*ClientRoute, ClientAction) {
	if r == nil {
		return nil, ActionServer
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, route := range r.routes {
		if route == nil || route.Matcher == nil {
			continue
		}
		if route.Matcher.Match(domain) {
			return route, route.Action
		}
	}

	// Default to server if no match
	return nil, ActionServer
}

// Routes returns all routes.
func (r *ClientRouter) Routes() []*ClientRoute {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.routes)
}

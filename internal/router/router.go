// Package router provides dynamic multi-upstream MCP routing (/mcp/{server})
// backed by CHAMBER's ControlPlaneStore with cached proxy instances.
package router

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"github.com/Aarav8861/Chamber/internal/proxy"
	"github.com/Aarav8861/Chamber/internal/storage"
)

// MultiRouter routes /mcp/{server} to dynamically registered MCP servers,
// falling back to defaultProxy for /mcp.
type MultiRouter struct {
	store        storage.ControlPlaneStore
	defaultProxy http.Handler
	inspector    proxy.ContextResponseInspector

	mu    sync.RWMutex
	cache map[string]*proxy.Proxy
}

// NewMultiRouter constructs a dynamic MCP router.
func NewMultiRouter(store storage.ControlPlaneStore, defaultProxy http.Handler, inspector proxy.ContextResponseInspector) *MultiRouter {
	return &MultiRouter{
		store:        store,
		defaultProxy: defaultProxy,
		inspector:    inspector,
		cache:        make(map[string]*proxy.Proxy),
	}
}

// Invalidate drops a cached proxy instance so updated upstream URLs take effect immediately.
func (mr *MultiRouter) Invalidate(name string) {
	mr.mu.Lock()
	defer mr.mu.Unlock()
	delete(mr.cache, name)
}

func (mr *MultiRouter) getOrBuildProxy(name, upstreamURL string) (*proxy.Proxy, error) {
	mr.mu.RLock()
	if p, ok := mr.cache[name]; ok {
		mr.mu.RUnlock()
		return p, nil
	}
	mr.mu.RUnlock()

	var opts []proxy.Option
	if mr.inspector != nil {
		opts = append(opts, proxy.WithContextResponseInspector(mr.inspector))
	}
	p, err := proxy.New(upstreamURL, opts...)
	if err != nil {
		return nil, err
	}

	mr.mu.Lock()
	mr.cache[name] = p
	mr.mu.Unlock()
	return p, nil
}

// ServeHTTP dispatches /mcp/{server} dynamically or forwards /mcp to defaultProxy.
func (mr *MultiRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if strings.HasPrefix(path, "/mcp/") {
		serverName := strings.Trim(strings.TrimPrefix(path, "/mcp/"), "/")
		if idx := strings.IndexByte(serverName, '/'); idx != -1 {
			serverName = serverName[:idx]
		}
		if serverName != "" {
			srv, err := mr.store.GetServer(r.Context(), serverName)
			if err != nil || !srv.Enabled {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"error": map[string]any{
						"code":    -32004,
						"message": "unknown or disabled MCP server: " + serverName,
					},
				})
				return
			}
			p, err := mr.getOrBuildProxy(srv.Name, srv.UpstreamURL)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"error":   map[string]any{"code": -32000, "message": err.Error()},
				})
				return
			}
			p.ServeHTTP(w, r)
			return
		}
	}

	mr.defaultProxy.ServeHTTP(w, r)
}

// Package proxy implements CHAMBER's core HTTP reverse proxy for MCP traffic.
package proxy

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

// Proxy forwards MCP Streamable HTTP / JSON-RPC requests to a validated upstream server.
type Proxy struct {
	target *url.URL
	rp     *httputil.ReverseProxy
}

// New creates a Proxy targeting upstreamURL (for example, "http://localhost:9000").
func New(upstreamURL string) (*Proxy, error) {
	parsed, err := url.Parse(upstreamURL)
	if err != nil {
		return nil, fmt.Errorf("parse upstream url: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("upstream url must use http or https scheme, got %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("upstream url must include a host")
	}

	// Dedicated transport pool tuned for concurrent and long-lived MCP connections.
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          500,
		MaxIdleConnsPerHost:   100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	rp := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(parsed)
			// Preserve the upstream host so virtual-hosted MCP servers accept the request.
			pr.Out.Host = parsed.Host
		},
		// Flush immediately (-1) so MCP Streamable HTTP / SSE chunks are never buffered.
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			// Tell outer proxies (like Nginx) not to buffer SSE streams.
			if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
				resp.Header.Set("X-Accel-Buffering", "no")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"error": map[string]any{
					"code":    -32000,
					"message": "upstream MCP server unreachable",
					"detail":  err.Error(),
				},
			})
		},
	}

	return &Proxy{
		target: parsed,
		rp:     rp,
	}, nil
}

// ServeHTTP satisfies http.Handler so Proxy can be wrapped in security middleware.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.rp.ServeHTTP(w, r)
}

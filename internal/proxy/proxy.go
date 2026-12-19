// Package proxy implements CHAMBER's core HTTP reverse proxy for MCP traffic.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxInspectResponseBytes = 2 << 20 // 2 MiB cap for JSON response inspection.

// ResponseBlock describes a security rejection or body rewrite (e.g. PII redaction)
// triggered while inspecting an upstream response.
type ResponseBlock struct {
	StatusCode   int
	ErrorCode    int
	Message      string
	ModifiedBody []byte
}

// ResponseInspector inspects JSON responses from upstream MCP servers before forwarding to the agent.
type ResponseInspector func(serverKey string, body []byte) *ResponseBlock

// ContextResponseInspector is like ResponseInspector but receives the request context (carrying tenant Identity).
type ContextResponseInspector func(ctx context.Context, serverKey string, body []byte) *ResponseBlock

// Option configures optional Proxy behavior.
type Option func(*Proxy)

// WithResponseInspector attaches a response-inspection hook (e.g., ManifestGuard).
func WithResponseInspector(fn ResponseInspector) Option {
	return func(p *Proxy) {
		p.inspector = fn
	}
}

// WithContextResponseInspector attaches a context-aware response-inspection hook.
func WithContextResponseInspector(fn ContextResponseInspector) Option {
	return func(p *Proxy) {
		p.ctxInspector = fn
	}
}

// Proxy forwards MCP Streamable HTTP / JSON-RPC requests to a validated upstream server.
type Proxy struct {
	target       *url.URL
	rp           *httputil.ReverseProxy
	inspector    ResponseInspector
	ctxInspector ContextResponseInspector
}

// New creates a Proxy targeting upstreamURL (for example, "http://localhost:9000").
func New(upstreamURL string, opts ...Option) (*Proxy, error) {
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

	p := &Proxy{target: parsed}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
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

	p.rp = &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(parsed)
			// Preserve the upstream host so virtual-hosted MCP servers accept the request.
			pr.Out.Host = parsed.Host
		},
		// Flush immediately (-1) so MCP Streamable HTTP / SSE chunks are never buffered.
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			// Never buffer SSE streams; tell outer proxies (like Nginx) not to buffer either.
			if strings.HasPrefix(ct, "text/event-stream") {
				resp.Header.Set("X-Accel-Buffering", "no")
				return nil
			}

			if (p.inspector != nil || p.ctxInspector != nil) && strings.Contains(ct, "application/json") {
				bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxInspectResponseBytes))
				_ = resp.Body.Close()
				if err != nil {
					return err
				}

				var block *ResponseBlock
				if p.ctxInspector != nil && resp.Request != nil {
					block = p.ctxInspector(resp.Request.Context(), parsed.Host, bodyBytes)
				} else if p.inspector != nil {
					block = p.inspector(parsed.Host, bodyBytes)
				}
				if block != nil {
					if block.StatusCode == 0 && len(block.ModifiedBody) > 0 {
						resp.Body = io.NopCloser(bytes.NewReader(block.ModifiedBody))
						resp.ContentLength = int64(len(block.ModifiedBody))
						resp.Header.Set("Content-Length", strconv.Itoa(len(block.ModifiedBody)))
						return nil
					}
					errBody, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"error": map[string]any{
							"code":    block.ErrorCode,
							"message": block.Message,
						},
					})
					resp.StatusCode = block.StatusCode
					resp.Status = fmt.Sprintf("%d %s", block.StatusCode, http.StatusText(block.StatusCode))
					resp.Body = io.NopCloser(bytes.NewReader(errBody))
					resp.ContentLength = int64(len(errBody))
					resp.Header.Set("Content-Type", "application/json")
					resp.Header.Set("Content-Length", strconv.Itoa(len(errBody)))
					return nil
				}

				resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				resp.ContentLength = int64(len(bodyBytes))
				resp.Header.Set("Content-Length", strconv.Itoa(len(bodyBytes)))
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

	return p, nil
}

// ServeHTTP satisfies http.Handler so Proxy can be wrapped in security middleware.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.rp.ServeHTTP(w, r)
}

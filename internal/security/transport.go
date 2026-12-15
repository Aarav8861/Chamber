// Package security implements CHAMBER's transport and protocol security middlewares.
package security

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const maxBodyBytes = 2 << 20 // 2 MiB limit prevents memory-exhaustion payloads.

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// TransportConfig controls Step 1.2 HTTP & MCP Streamable HTTP protections.
type TransportConfig struct {
	AllowedOrigins []string
	RequireOrigin  bool
}

// TransportGuard wraps an http.Handler with Origin validation and MCP header integrity checks.
type TransportGuard struct {
	next           http.Handler
	allowedOrigins map[string]struct{}
	requireOrigin  bool
}

func normalizeOrigin(o string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(o), "/"))
}

// NewTransportGuard constructs a TransportGuard middleware around next.
func NewTransportGuard(next http.Handler, cfg TransportConfig) *TransportGuard {
	allowed := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, o := range cfg.AllowedOrigins {
		norm := normalizeOrigin(o)
		if norm != "" && norm != "null" {
			allowed[norm] = struct{}{}
		}
	}
	return &TransportGuard{
		next:           next,
		allowedOrigins: allowed,
		requireOrigin:  cfg.RequireOrigin,
	}
}

type rpcEnvelope struct {
	Method string `json:"method"`
	Params struct {
		Name string `json:"name"`
		URI  string `json:"uri"`
	} `json:"params"`
}

func writeJSONRPCError(w http.ResponseWriter, status int, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
}

// ServeHTTP enforces Origin allowlisting (403) and Mcp-Method/Mcp-Name body integrity (400 / -32020).
func (g *TransportGuard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawOrigin := strings.TrimSpace(r.Header.Get("Origin"))
	if rawOrigin == "" && g.requireOrigin {
		writeJSONRPCError(w, http.StatusForbidden, -32003, "missing Origin header")
		return
	}
	if rawOrigin != "" {
		normOrigin := normalizeOrigin(rawOrigin)
		if _, ok := g.allowedOrigins[normOrigin]; !ok {
			writeJSONRPCError(w, http.StatusForbidden, -32003, "untrusted Origin header")
			return
		}
	}

	if r.Method == http.MethodPost {
		limited := http.MaxBytesReader(w, r.Body, maxBodyBytes)
		bodyBytes, err := io.ReadAll(limited)
		if err != nil {
			writeJSONRPCError(w, http.StatusRequestEntityTooLarge, -32600, "request body too large or unreadable")
			return
		}
		// Restore r.Body so downstream handlers/proxy can still forward the exact bytes.
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

		trimmed := bytes.TrimSpace(bodyBytes)
		if len(trimmed) > 0 && trimmed[0] == '[' {
			writeJSONRPCError(w, http.StatusBadRequest, -32600, "JSON-RPC batching is disabled for security")
			return
		}

		mcpMethod := strings.TrimSpace(r.Header.Get("Mcp-Method"))
		mcpName := strings.TrimSpace(r.Header.Get("Mcp-Name"))

		if mcpMethod != "" || mcpName != "" {
			var env rpcEnvelope
			if err := json.Unmarshal(bodyBytes, &env); err != nil {
				writeJSONRPCError(w, http.StatusBadRequest, -32700, "invalid JSON-RPC payload")
				return
			}

			if mcpMethod != "" && env.Method != mcpMethod {
				writeJSONRPCError(w, http.StatusBadRequest, -32020, "header-body mismatch: Mcp-Method does not match JSON-RPC method")
				return
			}

			if mcpName != "" {
				bodyTarget := env.Params.Name
				if bodyTarget == "" {
					bodyTarget = env.Params.URI
				}
				if bodyTarget != mcpName {
					writeJSONRPCError(w, http.StatusBadRequest, -32020, "header-body mismatch: Mcp-Name does not match JSON-RPC params")
					return
				}
			}
		}
	}

	g.next.ServeHTTP(w, r)
}

// NewSSRFSafeDialer returns a net.Dialer that blocks private/metadata IPs at socket connect time,
// defeating DNS rebinding TOCTOU race conditions.
func NewSSRFSafeDialer(timeout, keepAlive time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: keepAlive,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("parse dial address: %w", err)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("invalid dial ip %q: %w", host, err)
			}
			return checkAddrAllowed(addr.Unmap())
		},
	}
}

// ValidateExternalURL blocks SSRF targets (loopback, private networks, CGNAT, and 169.254.169.254).
func ValidateExternalURL(rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("disallowed url scheme %q", parsed.Scheme)
	}
	host := parsed.Hostname()
	if host == "" {
		return fmt.Errorf("url missing hostname")
	}

	// If host is already an IP literal, check it directly without DNS.
	if addr, err := netip.ParseAddr(host); err == nil {
		return checkAddrAllowed(addr.Unmap())
	}

	// Resolve hostname and reject if any returned IP is private, loopback, or link-local.
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("resolve host %q: %w", host, err)
	}
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return fmt.Errorf("invalid resolved ip for %q", host)
		}
		if err := checkAddrAllowed(addr.Unmap()); err != nil {
			return err
		}
	}
	return nil
}

func checkAddrAllowed(addr netip.Addr) error {
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		cgnatPrefix.Contains(addr) {
		return fmt.Errorf("ssrf blocked: target ip %s is non-public", addr.String())
	}
	return nil
}

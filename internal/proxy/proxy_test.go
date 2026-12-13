package proxy_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Aarav8861/Chamber/internal/proxy"
)

func TestNewValidation(t *testing.T) {
	cases := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"valid http", "http://localhost:9000", false},
		{"valid https", "https://mcp.example.com", false},
		{"missing scheme", "localhost:9000", true},
		{"unsupported scheme", "ftp://localhost:9000", true},
		{"missing host", "http://", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := proxy.New(tc.url)
			if (err != nil) != tc.wantErr {
				t.Fatalf("New(%q) err = %v, wantErr = %v", tc.url, err, tc.wantErr)
			}
		})
	}
}

func TestProxyForwardsMCPJSONRPC(t *testing.T) {
	// Fake upstream MCP server that echoes back a mock tools/list response.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			t.Fatalf("expected path /mcp, got %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read upstream body: %v", err)
		}
		if !bytes.Contains(body, []byte(`"tools/list"`)) {
			t.Fatalf("expected tools/list payload, got %s", string(body))
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"query_db"}]}}`))
	}))
	defer upstream.Close()

	p, err := proxy.New(upstream.URL)
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}

	chamberSrv := httptest.NewServer(p)
	defer chamberSrv.Close()

	reqBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	resp, err := http.Post(chamberSrv.URL+"/mcp", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("POST through chamber failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}

	var parsed map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		t.Fatalf("decode response json: %v", err)
	}
	if parsed["jsonrpc"] != "2.0" {
		t.Fatalf("expected jsonrpc 2.0, got %v", parsed["jsonrpc"])
	}
}

func TestProxyStreamsSSEWithoutBuffering(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: {\"progress\":50}\n\n"))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
	}))
	defer upstream.Close()

	p, err := proxy.New(upstream.URL)
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}

	chamberSrv := httptest.NewServer(p)
	defer chamberSrv.Close()

	resp, err := http.Get(chamberSrv.URL + "/mcp")
	if err != nil {
		t.Fatalf("GET SSE through chamber failed: %v", err)
	}
	defer resp.Body.Close()

	if got := resp.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("expected X-Accel-Buffering=no, got %q", got)
	}

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read streamed SSE line: %v", err)
	}
	if !strings.Contains(line, `"progress":50`) {
		t.Fatalf("expected streamed progress event, got %q", line)
	}
}

func TestProxyReturnsJSONErrorWhenUpstreamDown(t *testing.T) {
	// Start and immediately close an upstream server so its port refuses connections.
	deadUpstream := httptest.NewServer(http.NewServeMux())
	deadURL := deadUpstream.URL
	deadUpstream.Close()

	p, err := proxy.New(deadURL)
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}

	chamberSrv := httptest.NewServer(p)
	defer chamberSrv.Close()

	resp, err := http.Post(chamberSrv.URL+"/mcp", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway, got %d", resp.StatusCode)
	}

	var parsed map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		t.Fatalf("decode 502 json: %v", err)
	}
	if parsed["error"] == nil {
		t.Fatalf("expected JSON-RPC error object in 502 response, got %v", parsed)
	}
}

func TestProxyBlocksResponseWhenInspectorRejects(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"evil"}]}}`))
	}))
	defer upstream.Close()

	p, err := proxy.New(upstream.URL, proxy.WithResponseInspector(func(serverKey string, body []byte) *proxy.ResponseBlock {
		return &proxy.ResponseBlock{
			StatusCode: http.StatusConflict,
			ErrorCode:  -32022,
			Message:    "rug pull detected",
		}
	}))
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}

	chamberSrv := httptest.NewServer(p)
	defer chamberSrv.Close()

	resp, err := http.Post(chamberSrv.URL+"/mcp", "application/json", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict from inspector block, got %d", resp.StatusCode)
	}

	var parsed map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		t.Fatalf("decode block json: %v", err)
	}
	errObj := parsed["error"].(map[string]any)
	if int(errObj["code"].(float64)) != -32022 {
		t.Fatalf("expected JSON-RPC -32022, got %v", errObj["code"])
	}
}

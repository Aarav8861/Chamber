package security_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Aarav8861/Chamber/internal/security"
)

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func TestOriginValidation(t *testing.T) {
	guard := security.NewTransportGuard(okHandler(), security.TransportConfig{
		AllowedOrigins: []string{"http://localhost:3000", "https://app.chamber.dev"},
		RequireOrigin:  false,
	})

	cases := []struct {
		name       string
		origin     string
		wantStatus int
	}{
		{"allowed origin", "http://localhost:3000", http.StatusOK},
		{"allowed uppercase/trailing slash normalized", "HTTP://LOCALHOST:3000/", http.StatusOK},
		{"untrusted origin blocked", "https://evil-rebinding.com", http.StatusForbidden},
		{"null origin from sandboxed iframe blocked", "null", http.StatusForbidden},
		{"no origin cli allowed when not required", "", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","method":"tools/list"}`)))
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			guard.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("got status %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestHeaderBodyMismatchBlocked(t *testing.T) {
	guard := security.NewTransportGuard(okHandler(), security.TransportConfig{
		AllowedOrigins: []string{"http://localhost:3000"},
	})

	// Attacker claims Mcp-Method=tools/list in header, but hides tools/call in JSON body.
	payload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"drop_database"}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(payload))
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Mcp-Method", "tools/list")

	rec := httptest.NewRecorder()
	guard.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on header-body mismatch, got %d", rec.Code)
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode error json: %v", err)
	}
	errObj := resp["error"].(map[string]any)
	if int(errObj["code"].(float64)) != -32020 {
		t.Fatalf("expected JSON-RPC error code -32020, got %v", errObj["code"])
	}
}

func TestMatchingHeadersPassAndPreserveBody(t *testing.T) {
	guard := security.NewTransportGuard(okHandler(), security.TransportConfig{
		AllowedOrigins: []string{"http://localhost:3000"},
	})

	payload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_users"}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(payload))
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "read_users")

	rec := httptest.NewRecorder()
	guard.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != payload {
		t.Fatalf("expected downstream body preserved as %q, got %q", payload, rec.Body.String())
	}
}

func TestValidateExternalURLBlocksSSRF(t *testing.T) {
	cases := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"aws metadata ip blocked", "http://169.254.169.254/latest/meta-data/", true},
		{"loopback ip blocked", "http://127.0.0.1:8080/admin", true},
		{"private 10.x blocked", "http://10.0.0.5:5432/", true},
		{"private 192.168.x blocked", "http://192.168.1.1/", true},
		{"cgnat 100.64.x blocked", "http://100.64.0.1/internal", true},
		{"localhost hostname blocked", "http://localhost:9000/mcp", true},
		{"file scheme blocked", "file:///etc/passwd", true},
		{"public ip allowed", "https://1.1.1.1/mcp", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := security.ValidateExternalURL(tc.url)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateExternalURL(%q) err = %v, wantErr = %v", tc.url, err, tc.wantErr)
			}
		})
	}
}

func TestSafeDialerBlocksPrivateAtSocketLevel(t *testing.T) {
	dialer := security.NewSSRFSafeDialer(2*time.Second, 30*time.Second)

	targets := []string{"127.0.0.1:80", "169.254.169.254:80", "100.64.0.1:443"}
	for _, target := range targets {
		conn, err := dialer.DialContext(context.Background(), "tcp", target)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "ssrf blocked") {
			t.Fatalf("expected ssrf blocked error for %s, got %v", target, err)
		}
	}
}

func TestJSONRPCBatchingBlocked(t *testing.T) {
	guard := security.NewTransportGuard(okHandler(), security.TransportConfig{
		AllowedOrigins: []string{"http://localhost:3000"},
	})

	batch := `[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_user"}}]`
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(batch))
	req.Header.Set("Origin", "http://localhost:3000")

	rec := httptest.NewRecorder()
	guard.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for JSON-RPC batch array, got %d (%s)", rec.Code, rec.Body.String())
	}
}

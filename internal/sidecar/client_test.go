package sidecar_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/Aarav8861/Chamber/internal/sidecar"
)

func TestSQLMiddlewareRewritesAndBlocks(t *testing.T) {
	mockSidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(strings.ToUpper(req["sql"]), "DROP") {
			_ = json.NewEncoder(w).Encode(sidecar.SQLGuardResponse{
				Allowed: false,
				Reason:  "only read-only SELECT statements are allowed",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(sidecar.SQLGuardResponse{
			Allowed:   true,
			Rewritten: true,
			SafeSQL:   "SELECT id FROM orders WHERE orders.tenant_id = '" + req["tenant_id"] + "' LIMIT 100",
		})
	}))
	defer mockSidecar.Close()

	var forwardedSQL string
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env map[string]any
		_ = json.Unmarshal(body, &env)
		args := env["params"].(map[string]any)["arguments"].(map[string]any)
		forwardedSQL = args["sql"].(string)
		w.WriteHeader(http.StatusOK)
	})

	client := sidecar.NewClient(mockSidecar.URL)
	handler := sidecar.SQLMiddleware(client, false, downstream)

	// 1. Safe SELECT gets rewritten with tenant_id before reaching downstream.
	okPayload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db","arguments":{"sql":"SELECT id FROM orders"}}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(okPayload))
	req = req.WithContext(auth.WithIdentity(req.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(forwardedSQL, "orders.tenant_id = 'acme'") {
		t.Fatalf("expected rewritten tenant-isolated SQL downstream, got %q", forwardedSQL)
	}

	// 2. DROP TABLE gets blocked with 403 Forbidden.
	badPayload := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query_db","arguments":{"sql":"DROP TABLE users"}}}`
	req2 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(badPayload))
	req2 = req2.WithContext(auth.WithIdentity(req2.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for DROP TABLE, got %d", rec2.Code)
	}
}

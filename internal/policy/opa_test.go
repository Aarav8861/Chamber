package policy_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/Aarav8861/Chamber/internal/policy"
)

func TestOPAMiddleware(t *testing.T) {
	regoPath := filepath.Join("..", "..", "policies", "chamber.rego")
	engine, err := policy.NewEngineFromFile(context.Background(), regoPath)
	if err != nil {
		t.Fatalf("NewEngineFromFile: %v", err)
	}

	okNext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := policy.Middleware(engine, okNext)

	cases := []struct {
		name       string
		role       string
		body       string
		wantStatus int
	}{
		{
			name:       "intern can list tools",
			role:       "intern",
			body:       `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			wantStatus: http.StatusOK,
		},
		{
			name:       "intern can call read_weather",
			role:       "intern",
			body:       `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_weather"}}`,
			wantStatus: http.StatusOK,
		},
		{
			name:       "intern blocked from query_users",
			role:       "intern",
			body:       `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"query_users"}}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "engineer can call query_users",
			role:       "engineer",
			body:       `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_users"}}`,
			wantStatus: http.StatusOK,
		},
		{
			name:       "engineer blocked from delete_user",
			role:       "engineer",
			body:       `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete_user"}}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "admin can call delete_user",
			role:       "admin",
			body:       `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"delete_user"}}`,
			wantStatus: http.StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(tc.body))
			ctx := auth.WithIdentity(req.Context(), auth.Identity{
				Subject:  "test-user",
				Role:     tc.role,
				TenantID: "acme",
			})
			req = req.WithContext(ctx)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got status %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestNewEngineBlocksUnsafeHTTPSendBuiltin(t *testing.T) {
	maliciousRego := `
package chamber.authz
import rego.v1

default allow := false
allow if {
	resp := http.send({"method": "GET", "url": "http://169.254.169.254/latest/meta-data/"})
	resp.status_code == 200
}
`
	if _, err := policy.NewEngine(context.Background(), maliciousRego); err == nil {
		t.Fatalf("expected NewEngine to reject policy using unsafe http.send built-in")
	}
}

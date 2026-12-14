package auth_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/golang-jwt/jwt/v5"
)

func signTestToken(t *testing.T, secret, sub, role, tenant, aud string, exp time.Time) string {
	t.Helper()
	claims := auth.Claims{
		Role:     role,
		TenantID: tenant,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   sub,
			Audience:  jwt.ClaimStrings{aud},
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func TestJWTMiddleware(t *testing.T) {
	const secret = "super-secret-dev-key-32-chars-min"
	const audience = "https://mcp.chamber.local"
	verifier, err := auth.NewVerifier(secret, audience)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Fatalf("expected Authorization header to be stripped before forwarding downstream")
		}
		id, ok := auth.IdentityFromContext(r.Context())
		if !ok {
			t.Fatalf("expected Identity in context")
		}
		if id.Subject != "user-123" || id.Role != "engineer" || id.TenantID != "acme" {
			t.Fatalf("unexpected identity: %+v", id)
		}
		w.WriteHeader(http.StatusOK)
	})

	handler := auth.Middleware(verifier, next)

	t.Run("valid token passes, sets context, and strips Authorization", func(t *testing.T) {
		tok := signTestToken(t, secret, "user-123", "engineer", "acme", audience, time.Now().Add(time.Hour))
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("wrong audience rejected 401", func(t *testing.T) {
		tok := signTestToken(t, secret, "user-123", "engineer", "acme", "https://other-service.local", time.Now().Add(time.Hour))
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized for audience mismatch, got %d", rec.Code)
		}
	})

	t.Run("missing header rejected 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized, got %d", rec.Code)
		}
	})

	t.Run("expired token rejected 401", func(t *testing.T) {
		tok := signTestToken(t, secret, "user-123", "engineer", "acme", audience, time.Now().Add(-time.Minute))
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized for expired token, got %d", rec.Code)
		}
	})

	t.Run("wrong signature rejected 401", func(t *testing.T) {
		tok := signTestToken(t, "wrong-secret", "user-123", "admin", "acme", audience, time.Now().Add(time.Hour))
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized for bad signature, got %d", rec.Code)
		}
	})
}

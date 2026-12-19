// Package auth handles JWT verification and request identity context propagation.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

type contextKey string

const identityContextKey contextKey = "chamber_identity"

// Identity represents the verified caller extracted from a JWT.
type Identity struct {
	Subject  string `json:"sub"`
	Role     string `json:"role"`
	TenantID string `json:"tenant_id"`
}

// Claims defines the custom JWT payload expected by CHAMBER.
type Claims struct {
	Role     string `json:"role"`
	TenantID string `json:"tenant_id"`
	jwt.RegisteredClaims
}

// WithIdentity attaches an Identity to ctx.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityContextKey, id)
}

// IdentityFromContext retrieves the verified Identity from ctx, if present.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityContextKey).(Identity)
	return id, ok
}

// Verifier validates HS256 Bearer JWTs and optionally enforces RFC 8707 audience binding.
type Verifier struct {
	secret           []byte
	expectedAudience string
}

// NewVerifier creates a Verifier using secret and optional expectedAudience (e.g., "https://mcp.company.com").
func NewVerifier(secret, expectedAudience string) (*Verifier, error) {
	if strings.TrimSpace(secret) == "" {
		return nil, errors.New("jwt secret must not be empty")
	}
	return &Verifier{
		secret:           []byte(secret),
		expectedAudience: strings.TrimSpace(expectedAudience),
	}, nil
}

// Verify parses and validates tokenString, rejecting unsigned ("alg: none"), expired, or wrong-audience tokens.
func (v *Verifier) Verify(tokenString string) (Identity, error) {
	opts := []jwt.ParserOption{
		// Strictly pin HS256 to prevent algorithm-confusion and "alg: none" attacks.
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
	}
	if v.expectedAudience != "" {
		opts = append(opts, jwt.WithAudience(v.expectedAudience))
	}

	var claims Claims
	token, err := jwt.ParseWithClaims(
		tokenString,
		&claims,
		func(t *jwt.Token) (any, error) {
			return v.secret, nil
		},
		opts...,
	)
	if err != nil || !token.Valid {
		return Identity{}, fmt.Errorf("invalid token: %w", err)
	}
	if claims.Subject == "" {
		return Identity{}, errors.New("token missing subject (sub)")
	}
	return Identity{
		Subject:  claims.Subject,
		Role:     claims.Role,
		TenantID: claims.TenantID,
	}, nil
}

// Middleware enforces Bearer JWT authentication, injects Identity into r.Context(),
// and strips the Authorization header to prevent downstream token passthrough.
func Middleware(verifier TokenVerifier, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(authHeader, "Bearer ") {
			writeAuthError(w, "missing or invalid Authorization Bearer header")
			return
		}
		rawToken := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		id, err := verifier.Verify(rawToken)
		if err != nil {
			writeAuthError(w, err.Error())
			return
		}

		ctx := WithIdentity(r.Context(), id)
		cleanReq := r.Clone(ctx)
		// Prevent token passthrough so compromised MCP servers cannot steal caller JWTs.
		cleanReq.Header.Del("Authorization")
		next.ServeHTTP(w, cleanReq)
	})
}

func writeAuthError(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    -32001,
			"message": msg,
		},
	})
}

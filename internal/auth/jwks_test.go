package auth_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/golang-jwt/jwt/v5"
)

func TestJWKSVerifierRS256AndAudience(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"kid": "key-1",
					"n":   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer jwksSrv.Close()

	verifier, err := auth.NewJWKSVerifier(jwksSrv.URL, "https://idp.acme.com", "https://mcp.acme.com")
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}

	sign := func(iss, aud string) string {
		claims := auth.Claims{
			Role:     "admin",
			TenantID: "acme",
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   "okta-user-1",
				Issuer:    iss,
				Audience:  jwt.ClaimStrings{aud},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			},
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "key-1"
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatalf("sign rs256: %v", err)
		}
		return s
	}

	id, err := verifier.Verify(sign("https://idp.acme.com", "https://mcp.acme.com"))
	if err != nil {
		t.Fatalf("expected valid RS256 token, got %v", err)
	}
	if id.Subject != "okta-user-1" || id.Role != "admin" || id.TenantID != "acme" {
		t.Fatalf("unexpected identity: %+v", id)
	}

	if _, err := verifier.Verify(sign("https://idp.acme.com", "https://wrong-aud.com")); err == nil {
		t.Fatalf("expected wrong audience RS256 token to be rejected")
	}
	if _, err := verifier.Verify(sign("https://evil-idp.com", "https://mcp.acme.com")); err == nil {
		t.Fatalf("expected wrong issuer RS256 token to be rejected")
	}
}

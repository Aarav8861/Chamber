package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

// TokenVerifier is satisfied by both HS256 Verifier and RS256/ES256 JWKSVerifier.
type TokenVerifier interface {
	Verify(tokenString string) (Identity, error)
}

// JWKSVerifier validates OAuth 2.1 / OIDC RS256 and ES256 Bearer JWTs using a remote JWKS endpoint
// with cached public keys and automatic single-retry refresh on key rotation (kid miss).
type JWKSVerifier struct {
	jwksURL          string
	expectedIssuer   string
	expectedAudience string
	httpClient       *http.Client

	mu        sync.RWMutex
	keys      map[string]any
	fetchedAt time.Time
	cacheTTL  time.Duration
}

// NewJWKSVerifier creates a JWKSVerifier targeting jwksURL (e.g. Okta / Auth0 / Entra ID).
func NewJWKSVerifier(jwksURL, expectedIssuer, expectedAudience string) (*JWKSVerifier, error) {
	if strings.TrimSpace(jwksURL) == "" {
		return nil, errors.New("jwks url must not be empty")
	}
	return &JWKSVerifier{
		jwksURL:          strings.TrimSpace(jwksURL),
		expectedIssuer:   strings.TrimSpace(expectedIssuer),
		expectedAudience: strings.TrimSpace(expectedAudience),
		httpClient:       &http.Client{Timeout: 5 * time.Second},
		keys:             make(map[string]any),
		cacheTTL:         10 * time.Minute,
	}, nil
}

func (v *JWKSVerifier) refreshKeys() error {
	resp, err := v.httpClient.Get(v.jwksURL)
	if err != nil {
		return fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks endpoint returned status %d", resp.StatusCode)
	}

	var doc jwksDocument
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return fmt.Errorf("decode jwks: %w", err)
	}

	parsed := make(map[string]any, len(doc.Keys))
	for _, k := range doc.Keys {
		pub, err := parseJWK(k)
		if err != nil {
			continue
		}
		parsed[k.Kid] = pub
	}

	v.mu.Lock()
	v.keys = parsed
	v.fetchedAt = time.Now()
	v.mu.Unlock()
	return nil
}

func parseJWK(k jwkKey) (any, error) {
	switch k.Kty {
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nb),
			E: int(new(big.Int).SetBytes(eb).Int64()),
		}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported kty %q", k.Kty)
	}
}

func (v *JWKSVerifier) lookupKey(kid string) (any, error) {
	v.mu.RLock()
	expired := time.Since(v.fetchedAt) > v.cacheTTL || len(v.keys) == 0
	pub, ok := v.keys[kid]
	v.mu.RUnlock()

	if !expired && ok {
		return pub, nil
	}
	if err := v.refreshKeys(); err != nil {
		return nil, err
	}
	v.mu.RLock()
	pub, ok = v.keys[kid]
	v.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("jwks key id %q not found", kid)
	}
	return pub, nil
}

// Verify strictly validates RS256/ES256 tokens, expiration, issuer, and audience.
func (v *JWKSVerifier) Verify(tokenString string) (Identity, error) {
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg(), jwt.SigningMethodES256.Alg()}),
		jwt.WithExpirationRequired(),
	}
	if v.expectedAudience != "" {
		opts = append(opts, jwt.WithAudience(v.expectedAudience))
	}
	if v.expectedIssuer != "" {
		opts = append(opts, jwt.WithIssuer(v.expectedIssuer))
	}

	var claims Claims
	token, err := jwt.ParseWithClaims(tokenString, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return v.lookupKey(kid)
	}, opts...)
	if err != nil || !token.Valid {
		return Identity{}, fmt.Errorf("invalid oauth jwt: %w", err)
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

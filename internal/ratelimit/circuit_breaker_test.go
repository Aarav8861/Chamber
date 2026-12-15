package ratelimit_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/Aarav8861/Chamber/internal/ratelimit"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func setupTestBreaker(t *testing.T, cfg ratelimit.Config) (*miniredis.Miniredis, *ratelimit.CircuitBreaker) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return mr, ratelimit.NewCircuitBreaker(rdb, cfg)
}

func TestBudgetEnforcesRunawayLoopCapAndIsolatesTools(t *testing.T) {
	_, cb := setupTestBreaker(t, ratelimit.Config{
		MaxCalls:         3,
		Window:           60 * time.Second,
		FailureThreshold: 5,
		Cooldown:         30 * time.Second,
	})

	okNext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := ratelimit.Middleware(cb, okNext)

	callTool := func(tool string) int {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `"}}`
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
		req = req.WithContext(auth.WithIdentity(req.Context(), auth.Identity{
			Subject:  "agent-1",
			Role:     "engineer",
			TenantID: "acme",
		}))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	// 3 calls to query_db succeed; 4th trips runaway-loop budget (429).
	for i := 1; i <= 3; i++ {
		if code := callTool("query_db"); code != http.StatusOK {
			t.Fatalf("call %d expected 200 OK, got %d", i, code)
		}
	}
	if code := callTool("query_db"); code != http.StatusTooManyRequests {
		t.Fatalf("call 4 expected 429 Too Many Requests, got %d", code)
	}

	// A different tool (read_weather) has its own isolated budget.
	if code := callTool("read_weather"); code != http.StatusOK {
		t.Fatalf("expected isolated tool budget to pass with 200, got %d", code)
	}
}

func TestCircuitBreakerOpensOnConsecutiveFailuresAndRecoversAfterCooldown(t *testing.T) {
	mr, cb := setupTestBreaker(t, ratelimit.Config{
		MaxCalls:         50,
		Window:           60 * time.Second,
		FailureThreshold: 3,
		Cooldown:         15 * time.Second,
	})

	upstreamHealthy := false
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !upstreamHealthy {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := ratelimit.Middleware(cb, downstream)

	send := func() int {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_db"}}`
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
		req = req.WithContext(auth.WithIdentity(req.Context(), auth.Identity{
			Subject:  "agent-1",
			TenantID: "acme",
		}))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	// First 3 upstream 502 failures trip the circuit breaker OPEN.
	for i := 1; i <= 3; i++ {
		if code := send(); code != http.StatusBadGateway {
			t.Fatalf("failure %d expected 502, got %d", i, code)
		}
	}

	// Next call fails fast with 429 without even hitting downstream (even if upstream recovers).
	upstreamHealthy = true
	if code := send(); code != http.StatusTooManyRequests {
		t.Fatalf("expected fail-fast 429 while circuit OPEN, got %d", code)
	}

	// Fast-forward Redis TTL past 15s cooldown -> circuit closes and traffic succeeds again!
	mr.FastForward(16 * time.Second)
	if code := send(); code != http.StatusOK {
		t.Fatalf("expected 200 OK after cooldown expired, got %d", code)
	}
}

func TestRedisOutageFailClosedVsFailOpen(t *testing.T) {
	mr, cbClosed := setupTestBreaker(t, ratelimit.Config{MaxCalls: 5, Window: time.Minute, FailOpen: false})
	addr := mr.Addr()
	mr.Close() // Simulate Redis down.

	okNext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"query_db"}}`))
	rec := httptest.NewRecorder()
	ratelimit.Middleware(cbClosed, okNext).ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when Redis down and FailOpen=false, got %d", rec.Code)
	}

	rdb := redis.NewClient(&redis.Options{Addr: addr, MaxRetries: 0, DialTimeout: 50 * time.Millisecond})
	defer rdb.Close()
	cbOpen := ratelimit.NewCircuitBreaker(rdb, ratelimit.Config{MaxCalls: 5, Window: time.Minute, FailOpen: true})

	req2 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"query_db"}}`))
	rec2 := httptest.NewRecorder()
	ratelimit.Middleware(cbOpen, okNext).ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 when Redis down and FailOpen=true, got %d", rec2.Code)
	}
}

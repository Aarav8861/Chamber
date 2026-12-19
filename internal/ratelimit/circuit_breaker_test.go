package ratelimit_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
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

func TestSlidingWindowPreventsBoundaryBurst(t *testing.T) {
	// Start at 50s into a 60s window (10:00:50).
	fakeNow := time.Unix(6000+50, 0)
	_, cb := setupTestBreaker(t, ratelimit.Config{
		MaxCalls:         4,
		Window:           60 * time.Second,
		FailureThreshold: 5,
		Cooldown:         30 * time.Second,
		Now:              func() time.Time { return fakeNow },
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

	// Send 4 calls at 10:00:50 -> all 4 allowed.
	for i := 1; i <= 4; i++ {
		if code := callTool("query_db"); code != http.StatusOK {
			t.Fatalf("call %d expected 200 OK, got %d", i, code)
		}
	}

	// Advance 15 seconds to 10:01:05 (new fixed bucket, 55/60 overlap = weight ~0.916).
	// Sliding window estimates 4 * 0.916 = 3 calls already, so only 1 more passes before blocking!
	fakeNow = fakeNow.Add(15 * time.Second)
	if code := callTool("query_db"); code != http.StatusOK {
		t.Fatalf("expected 1st call in new window to pass, got %d", code)
	}
	if code := callTool("query_db"); code != http.StatusTooManyRequests {
		t.Fatalf("expected sliding window to block boundary burst with 429, got %d", code)
	}

	// Different tool keeps an isolated budget.
	if code := callTool("read_weather"); code != http.StatusOK {
		t.Fatalf("expected isolated tool budget to pass with 200, got %d", code)
	}
}

func TestCircuitBreakerHalfOpenProbePreventsThunderingHerd(t *testing.T) {
	mr, cb := setupTestBreaker(t, ratelimit.Config{
		MaxCalls:          50,
		Window:            60 * time.Second,
		FailureThreshold:  3,
		Cooldown:          15 * time.Second,
		HalfOpenMaxProbes: 1,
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

	// 1. 3 failures trip circuit CLOSED -> OPEN.
	for i := 1; i <= 3; i++ {
		if code := send(); code != http.StatusBadGateway {
			t.Fatalf("failure %d expected 502, got %d", i, code)
		}
	}
	if code := send(); code != http.StatusTooManyRequests {
		t.Fatalf("expected fail-fast 429 while OPEN, got %d", code)
	}

	// 2. Cooldown expires -> enters HALF-OPEN. If probe still fails, re-opens immediately!
	mr.FastForward(16 * time.Second)
	if code := send(); code != http.StatusBadGateway {
		t.Fatalf("expected 1 half-open probe to reach downstream and get 502, got %d", code)
	}
	if code := send(); code != http.StatusTooManyRequests {
		t.Fatalf("expected failed half-open probe to immediately re-OPEN circuit (429), got %d", code)
	}

	// 3. Cooldown expires again, upstream is healthy -> 1 probe succeeds -> circuit CLOSES for all!
	mr.FastForward(16 * time.Second)
	upstreamHealthy = true
	if code := send(); code != http.StatusOK {
		t.Fatalf("expected healthy half-open probe to succeed (200), got %d", code)
	}
	if code := send(); code != http.StatusOK {
		t.Fatalf("expected circuit CLOSED after successful probe (200), got %d", code)
	}
}

func TestRedisOutageFailClosedVsFailOpen(t *testing.T) {
	mr, cbClosed := setupTestBreaker(t, ratelimit.Config{MaxCalls: 5, Window: time.Minute, FailOpen: false})
	addr := mr.Addr()
	mr.Close()

	okNext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"query_db"}}`))
	rec := httptest.NewRecorder()
	ratelimit.Middleware(cbClosed, okNext).ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when Redis down and FailOpen=false, got %d", rec.Code)
	}

	rdb := redis.NewClient(&redis.Options{Addr: addr, MaxRetries: 0, DialTimeout: 25 * time.Millisecond})
	defer rdb.Close()
	cbOpen := ratelimit.NewCircuitBreaker(rdb, ratelimit.Config{MaxCalls: 5, Window: time.Minute, FailOpen: true})

	req2 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"query_db"}}`))
	rec2 := httptest.NewRecorder()
	ratelimit.Middleware(cbOpen, okNext).ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 when Redis down and FailOpen=true, got %d", rec2.Code)
	}
}

func TestBudgetProviderAndRetryAfterHeader(t *testing.T) {
	fakeNow := time.Unix(7000, 0)
	_, cb := setupTestBreaker(t, ratelimit.Config{
		MaxCalls: 100, // high default; per-tenant override lowers to 2
		Window:   60 * time.Second,
		Now:      func() time.Time { return fakeNow },
	})
	cb.SetBudgetProvider(func(ctx context.Context, tenantID string) (int, time.Duration) {
		if tenantID == "tight" {
			return 2, 30 * time.Second
		}
		return 0, 0
	})

	okNext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := ratelimit.Middleware(cb, okNext)

	send := func(tenant string) *httptest.ResponseRecorder {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_weather"}}`
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
		req = req.WithContext(auth.WithIdentity(req.Context(), auth.Identity{
			Subject:  "agent-budget",
			Role:     "engineer",
			TenantID: tenant,
		}))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	if rec := send("tight"); rec.Code != http.StatusOK {
		t.Fatalf("call 1 expected 200, got %d", rec.Code)
	}
	if rec := send("tight"); rec.Code != http.StatusOK {
		t.Fatalf("call 2 expected 200, got %d", rec.Code)
	}
	rec3 := send("tight")
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("call 3 expected 429 from live BudgetProvider, got %d", rec3.Code)
	}
	ra := rec3.Header().Get("Retry-After")
	secs, err := strconv.Atoi(ra)
	if err != nil || secs < 1 {
		t.Fatalf("expected positive integer Retry-After header on 429, got %q (err=%v)", ra, err)
	}
}

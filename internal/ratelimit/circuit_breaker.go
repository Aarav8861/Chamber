// Package ratelimit implements distributed Redis Lua circuit breakers and call budgets
// to stop runaway AI agent loops and downstream retry storms across stateless proxy replicas.
package ratelimit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/redis/go-redis/v9"
)

const maxBreakerBodyBytes = 2 << 20 // 2 MiB

// Config controls per-tool call budgets and failure-triggered circuit breaking.
type Config struct {
	MaxCalls         int
	Window           time.Duration
	FailureThreshold int
	Cooldown         time.Duration
	FailOpen         bool
}

// DefaultConfig returns sensible production defaults for runaway-loop protection.
func DefaultConfig() Config {
	return Config{
		MaxCalls:         20,
		Window:           60 * time.Second,
		FailureThreshold: 5,
		Cooldown:         30 * time.Second,
		FailOpen:         false,
	}
}

// Atomic Lua script:
// KEYS[1] = open circuit flag key, KEYS[2] = budget counter key
// ARGV[1] = maxCalls, ARGV[2] = windowSeconds
// Returns {allowed (1 or 0), reasonCode (0=ok, 1=circuit_open, 2=budget_exceeded), currentCount}
var allowScript = redis.NewScript(`
if redis.call("EXISTS", KEYS[1]) == 1 then
	return {0, 1, 0}
end

local current = redis.call("INCR", KEYS[2])
if current == 1 then
	redis.call("EXPIRE", KEYS[2], tonumber(ARGV[2]))
end

if current > tonumber(ARGV[1]) then
	return {0, 2, current}
end

return {1, 0, current}
`)

// Atomic Lua script for recording downstream 5xx failures and tripping the circuit OPEN.
var failureScript = redis.NewScript(`
local fails = redis.call("INCR", KEYS[1])
if fails == 1 then
	redis.call("EXPIRE", KEYS[1], tonumber(ARGV[2]))
end
if fails >= tonumber(ARGV[1]) then
	redis.call("SET", KEYS[2], "open", "EX", tonumber(ARGV[3]))
	redis.call("DEL", KEYS[1])
	return 1
end
return 0
`)

// CircuitBreaker coordinates distributed budgets and circuit states via Redis Lua scripts.
type CircuitBreaker struct {
	rdb *redis.Client
	cfg Config
}

// NewCircuitBreaker creates a CircuitBreaker backed by rdb.
func NewCircuitBreaker(rdb *redis.Client, cfg Config) *CircuitBreaker {
	if cfg.MaxCalls <= 0 {
		cfg.MaxCalls = DefaultConfig().MaxCalls
	}
	if cfg.Window <= 0 {
		cfg.Window = DefaultConfig().Window
	}
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = DefaultConfig().FailureThreshold
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = DefaultConfig().Cooldown
	}
	return &CircuitBreaker{rdb: rdb, cfg: cfg}
}

// Decision describes whether a tool call is permitted.
type Decision struct {
	Allowed bool
	Reason  string
	Count   int64
}

func keyNames(scopeKey string) (openKey, budgetKey, failKey string) {
	return "chamber:cb:open:" + scopeKey,
		"chamber:cb:budget:" + scopeKey,
		"chamber:cb:fails:" + scopeKey
}

// Allow atomically checks circuit state and increments the sliding/window call counter.
func (cb *CircuitBreaker) Allow(ctx context.Context, scopeKey string) (Decision, error) {
	openKey, budgetKey, _ := keyNames(scopeKey)
	windowSec := int(cb.cfg.Window.Seconds())
	if windowSec < 1 {
		windowSec = 1
	}

	res, err := allowScript.Run(ctx, cb.rdb, []string{openKey, budgetKey}, cb.cfg.MaxCalls, windowSec).Int64Slice()
	if err != nil {
		return Decision{}, err
	}
	if len(res) < 3 {
		return Decision{}, fmt.Errorf("unexpected lua response length %d", len(res))
	}

	allowed := res[0] == 1
	reasonCode := res[1]
	count := res[2]

	switch reasonCode {
	case 1:
		return Decision{Allowed: false, Reason: "circuit breaker open due to consecutive upstream failures", Count: count}, nil
	case 2:
		return Decision{Allowed: false, Reason: fmt.Sprintf("runaway loop guard: exceeded %d calls per %s", cb.cfg.MaxCalls, cb.cfg.Window), Count: count}, nil
	default:
		return Decision{Allowed: allowed, Reason: "ok", Count: count}, nil
	}
}

// RecordSuccess resets the consecutive failure counter for scopeKey.
func (cb *CircuitBreaker) RecordSuccess(ctx context.Context, scopeKey string) error {
	_, _, failKey := keyNames(scopeKey)
	return cb.rdb.Del(ctx, failKey).Err()
}

// RecordFailure increments consecutive failures and opens the circuit if FailureThreshold is reached.
func (cb *CircuitBreaker) RecordFailure(ctx context.Context, scopeKey string) (tripped bool, err error) {
	openKey, _, failKey := keyNames(scopeKey)
	windowSec := int(cb.cfg.Window.Seconds())
	if windowSec < 1 {
		windowSec = 1
	}
	cooldownSec := int(cb.cfg.Cooldown.Seconds())
	if cooldownSec < 1 {
		cooldownSec = 1
	}

	val, err := failureScript.Run(ctx, cb.rdb, []string{failKey, openKey}, cb.cfg.FailureThreshold, windowSec, cooldownSec).Int64()
	if err != nil {
		return false, err
	}
	return val == 1, nil
}

type rpcToolCall struct {
	Method string `json:"method"`
	Params struct {
		Name string `json:"name"`
	} `json:"params"`
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// Flush forwards http.Flusher so SSE streaming continues working through this middleware.
func (sr *statusRecorder) Flush() {
	if flusher, ok := sr.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Middleware enforces per-(tenant, user, tool) budgets and failure circuit breaking on tools/call.
func Middleware(cb *CircuitBreaker, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}

		limited := http.MaxBytesReader(w, r.Body, maxBreakerBodyBytes)
		bodyBytes, err := io.ReadAll(limited)
		if err != nil {
			writeBreakerError(w, http.StatusRequestEntityTooLarge, -32600, "request body too large or unreadable")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

		var rpc rpcToolCall
		if err := json.Unmarshal(bodyBytes, &rpc); err != nil || rpc.Method != "tools/call" {
			// Only budget/circuit-break actual tool executions (not tools/list or ping).
			next.ServeHTTP(w, r)
			return
		}

		id, _ := auth.IdentityFromContext(r.Context())
		tenant := id.TenantID
		if tenant == "" {
			tenant = "default"
		}
		subject := id.Subject
		if subject == "" {
			subject = "anonymous"
		}
		scopeKey := fmt.Sprintf("%s:%s:%s", tenant, subject, rpc.Params.Name)

		decision, err := cb.Allow(r.Context(), scopeKey)
		if err != nil {
			if cb.cfg.FailOpen {
				next.ServeHTTP(w, r)
				return
			}
			writeBreakerError(w, http.StatusServiceUnavailable, -32029, "circuit breaker unavailable (fail-closed)")
			return
		}

		if !decision.Allowed {
			writeBreakerError(w, http.StatusTooManyRequests, -32029, decision.Reason)
			return
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		if rec.status >= http.StatusInternalServerError {
			_, _ = cb.RecordFailure(r.Context(), scopeKey)
		} else if rec.status < http.StatusBadRequest {
			_ = cb.RecordSuccess(r.Context(), scopeKey)
		}
	})
}

func writeBreakerError(w http.ResponseWriter, status int, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
}

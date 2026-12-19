// Package ratelimit implements distributed Redis Lua circuit breakers and sliding-window
// call budgets to stop runaway AI agent loops and downstream retry storms across replicas.
package ratelimit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/redis/go-redis/v9"
)

const (
	maxBreakerBodyBytes = 2 << 20 // 2 MiB
	redisOpTimeout      = 25 * time.Millisecond
)

// Config controls sliding-window call budgets and 3-state circuit breaking.
type Config struct {
	MaxCalls          int
	Window            time.Duration
	FailureThreshold  int
	Cooldown          time.Duration
	HalfOpenMaxProbes int
	FailOpen          bool
	Now               func() time.Time // Optional clock override for deterministic tests.
}

// DefaultConfig returns sensible production defaults for runaway-loop protection.
func DefaultConfig() Config {
	return Config{
		MaxCalls:          20,
		Window:            60 * time.Second,
		FailureThreshold:  5,
		Cooldown:          30 * time.Second,
		HalfOpenMaxProbes: 1,
		FailOpen:          false,
	}
}

// Atomic Lua script:
// KEYS[1] = openKey (expires after Cooldown)
// KEYS[2] = trippedKey (persists past Cooldown so we know we entered HALF-OPEN)
// KEYS[3] = probesKey (caps concurrent HALF-OPEN test probes)
// KEYS[4] = currentWindowKey
// KEYS[5] = prevWindowKey
// ARGV[1] = maxProbes, ARGV[2] = maxCalls, ARGV[3] = windowSeconds, ARGV[4] = prevWeight (0..1)
// Returns {allowed (1|0), reasonCode (0=ok, 1=open, 2=half_open_cap, 3=budget_exceeded), count}
var allowScript = redis.NewScript(`
if redis.call("EXISTS", KEYS[1]) == 1 then
	return {0, 1, 0}
end

if redis.call("EXISTS", KEYS[2]) == 1 then
	local probes = redis.call("INCR", KEYS[3])
	if probes == 1 then
		redis.call("EXPIRE", KEYS[3], 10)
	end
	if probes > tonumber(ARGV[1]) then
		return {0, 2, probes}
	end
	return {1, 0, probes}
end

local prev = tonumber(redis.call("GET", KEYS[5]) or "0")
local curr = tonumber(redis.call("GET", KEYS[4]) or "0")
local weight = tonumber(ARGV[4])
local estimated = math.floor(prev * weight + curr)

if estimated >= tonumber(ARGV[2]) then
	return {0, 3, estimated}
end

local updated = redis.call("INCR", KEYS[4])
if updated == 1 then
	redis.call("EXPIRE", KEYS[4], tonumber(ARGV[3]) * 2)
end

return {1, 0, estimated + 1}
`)

// Atomic Lua script for recording downstream 5xx failures and tripping CLOSED/HALF-OPEN -> OPEN.
// KEYS[1] = failKey, KEYS[2] = openKey, KEYS[3] = trippedKey, KEYS[4] = probesKey
// ARGV[1] = failureThreshold, ARGV[2] = windowSec, ARGV[3] = cooldownSec
var failureScript = redis.NewScript(`
if redis.call("EXISTS", KEYS[3]) == 1 then
	redis.call("SET", KEYS[2], "open", "EX", tonumber(ARGV[3]))
	redis.call("SET", KEYS[3], "1", "EX", tonumber(ARGV[3]) * 4)
	redis.call("DEL", KEYS[4])
	return 1
end

local fails = redis.call("INCR", KEYS[1])
if fails == 1 then
	redis.call("EXPIRE", KEYS[1], tonumber(ARGV[2]))
end
if fails >= tonumber(ARGV[1]) then
	redis.call("SET", KEYS[2], "open", "EX", tonumber(ARGV[3]))
	redis.call("SET", KEYS[3], "1", "EX", tonumber(ARGV[3]) * 4)
	redis.call("DEL", KEYS[1], KEYS[4])
	return 1
end
return 0
`)

// BudgetProvider supplies hot-reloaded per-tenant (maxCalls, window) limits.
type BudgetProvider func(ctx context.Context, tenantID string) (maxCalls int, window time.Duration)

// CircuitBreaker coordinates distributed sliding-window budgets and 3-state circuits via Redis Lua.
type CircuitBreaker struct {
	rdb            *redis.Client
	cfg            Config
	now            func() time.Time
	budgetProvider BudgetProvider
}

// SetBudgetProvider enables live per-tenant rate-limit overrides with zero restarts.
func (cb *CircuitBreaker) SetBudgetProvider(fn BudgetProvider) {
	cb.budgetProvider = fn
}

// NewCircuitBreaker creates a CircuitBreaker backed by rdb.
func NewCircuitBreaker(rdb *redis.Client, cfg Config) *CircuitBreaker {
	defaults := DefaultConfig()
	if cfg.MaxCalls <= 0 {
		cfg.MaxCalls = defaults.MaxCalls
	}
	if cfg.Window <= 0 {
		cfg.Window = defaults.Window
	}
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = defaults.FailureThreshold
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = defaults.Cooldown
	}
	if cfg.HalfOpenMaxProbes <= 0 {
		cfg.HalfOpenMaxProbes = defaults.HalfOpenMaxProbes
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &CircuitBreaker{rdb: rdb, cfg: cfg, now: nowFn}
}

// Decision describes whether a tool call is permitted.
type Decision struct {
	Allowed bool
	Reason  string
	Count   int64
}

func keyNames(scopeKey string) (openKey, trippedKey, probesKey, failKey string) {
	return "chamber:cb:open:" + scopeKey,
		"chamber:cb:tripped:" + scopeKey,
		"chamber:cb:probes:" + scopeKey,
		"chamber:cb:fails:" + scopeKey
}

// Allow atomically evaluates circuit state (CLOSED/OPEN/HALF-OPEN) and sliding-window budget.
func (cb *CircuitBreaker) Allow(ctx context.Context, scopeKey string, overrides ...any) (Decision, error) {
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()

	maxCalls := cb.cfg.MaxCalls
	window := cb.cfg.Window
	if len(overrides) >= 2 {
		if mc, ok := overrides[0].(int); ok && mc > 0 {
			maxCalls = mc
		}
		if wd, ok := overrides[1].(time.Duration); ok && wd > 0 {
			window = wd
		}
	}

	openKey, trippedKey, probesKey, _ := keyNames(scopeKey)
	windowSec := int64(math.Max(1, window.Seconds()))
	nowSec := cb.now().Unix()
	currBucket := nowSec / windowSec
	prevBucket := currBucket - 1
	elapsedInBucket := float64(nowSec % windowSec)
	prevWeight := float64(windowSec-int64(elapsedInBucket)) / float64(windowSec)

	currKey := fmt.Sprintf("chamber:rl:%s:%d", scopeKey, currBucket)
	prevKey := fmt.Sprintf("chamber:rl:%s:%d", scopeKey, prevBucket)

	res, err := allowScript.Run(
		opCtx,
		cb.rdb,
		[]string{openKey, trippedKey, probesKey, currKey, prevKey},
		cb.cfg.HalfOpenMaxProbes,
		maxCalls,
		windowSec,
		fmt.Sprintf("%.6f", prevWeight),
	).Int64Slice()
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
		return Decision{Allowed: false, Reason: "circuit breaker OPEN due to consecutive upstream failures", Count: count}, nil
	case 2:
		return Decision{Allowed: false, Reason: "circuit breaker HALF-OPEN probe limit reached", Count: count}, nil
	case 3:
		return Decision{Allowed: false, Reason: fmt.Sprintf("runaway loop guard: exceeded %d calls per %s (sliding window)", maxCalls, window), Count: count}, nil
	default:
		return Decision{Allowed: allowed, Reason: "ok", Count: count}, nil
	}
}

// RecordSuccess resets failure and half-open state, transitioning HALF-OPEN -> CLOSED.
func (cb *CircuitBreaker) RecordSuccess(ctx context.Context, scopeKey string) error {
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()

	openKey, trippedKey, probesKey, failKey := keyNames(scopeKey)
	return cb.rdb.Del(opCtx, failKey, openKey, trippedKey, probesKey).Err()
}

// RecordFailure increments consecutive failures and opens (or re-opens) the circuit.
func (cb *CircuitBreaker) RecordFailure(ctx context.Context, scopeKey string) (tripped bool, err error) {
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()

	openKey, trippedKey, probesKey, failKey := keyNames(scopeKey)
	windowSec := int64(math.Max(1, cb.cfg.Window.Seconds()))
	cooldownSec := int64(math.Max(1, cb.cfg.Cooldown.Seconds()))

	val, err := failureScript.Run(
		opCtx,
		cb.rdb,
		[]string{failKey, openKey, trippedKey, probesKey},
		cb.cfg.FailureThreshold,
		windowSec,
		cooldownSec,
	).Int64()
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

// Middleware enforces per-(tenant, user, tool) sliding-window budgets and 3-state circuit breaking.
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

		var maxCallsOverride int
		var windowOverride time.Duration
		if cb.budgetProvider != nil {
			maxCallsOverride, windowOverride = cb.budgetProvider(r.Context(), tenant)
		}

		decision, err := cb.Allow(r.Context(), scopeKey, maxCallsOverride, windowOverride)
		if err != nil {
			if cb.cfg.FailOpen {
				next.ServeHTTP(w, r)
				return
			}
			writeBreakerError(w, http.StatusServiceUnavailable, -32029, "circuit breaker unavailable (fail-closed)")
			return
		}

		if !decision.Allowed {
			retryAfterSec := int(cb.cfg.Cooldown.Seconds())
			if retryAfterSec < 1 {
				retryAfterSec = 1
			}
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfterSec))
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

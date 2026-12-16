package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/Aarav8861/Chamber/internal/hitl"
	"github.com/Aarav8861/Chamber/internal/metrics"
	"github.com/Aarav8861/Chamber/internal/policy"
	"github.com/Aarav8861/Chamber/internal/proxy"
	"github.com/Aarav8861/Chamber/internal/ratelimit"
	"github.com/Aarav8861/Chamber/internal/security"
	"github.com/Aarav8861/Chamber/internal/sidecar"
	"github.com/Aarav8861/Chamber/internal/storage"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func envOrDefault(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func envIntOrDefault(key string, fallback int) int {
	if val := os.Getenv(key); val != "" {
		if n, err := strconv.Atoi(val); err == nil {
			return n
		}
	}
	return fallback
}

func main() {
	listenAddr := envOrDefault("CHAMBER_LISTEN_ADDR", ":8080")
	upstreamURL := envOrDefault("CHAMBER_UPSTREAM_URL", "http://localhost:9000")

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	var pinStore security.PinStore = security.NewInMemoryPinStore()
	var hitlStore hitl.Store = hitl.NewInMemoryStore()
	var auditLogger *storage.AuditLogger

	if pgDSN := os.Getenv("CHAMBER_POSTGRES_DSN"); pgDSN != "" {
		pool, err := pgxpool.New(rootCtx, pgDSN)
		if err != nil {
			log.Fatalf("connect postgres: %v", err)
		}
		defer pool.Close()
		if err := storage.Migrate(rootCtx, pool); err != nil {
			log.Fatalf("migrate postgres schema: %v", err)
		}
		pinStore = storage.NewPostgresPinStore(pool)
		hitlStore = storage.NewPostgresHITLStore(pool)
		auditLogger = storage.NewAuditLogger(rootCtx, pool)
		log.Println("PostgreSQL persistence enabled (manifest_pins, audit_logs, hitl_approvals)")
	}

	manifestGuard := security.NewManifestGuard(pinStore)

	var scClient *sidecar.Client
	sidecarFailOpen := strings.EqualFold(envOrDefault("CHAMBER_SIDECAR_FAIL_OPEN", "false"), "true")
	if sidecarURL := os.Getenv("CHAMBER_SIDECAR_URL"); sidecarURL != "" {
		scClient = sidecar.NewClient(sidecarURL)
	}

	mcpProxy, err := proxy.New(upstreamURL, proxy.WithResponseInspector(func(serverKey string, body []byte) *proxy.ResponseBlock {
		if scClient != nil {
			if dec := scClient.InspectResponse(context.Background(), body, sidecarFailOpen); dec != nil {
				if dec.Blocked {
					return &proxy.ResponseBlock{
						StatusCode: dec.StatusCode,
						ErrorCode:  dec.ErrorCode,
						Message:    dec.Message,
					}
				}
				if len(dec.ModifiedBody) > 0 {
					return &proxy.ResponseBlock{ModifiedBody: dec.ModifiedBody}
				}
			}
		}
		if res := manifestGuard.InspectToolsList(serverKey, body); res != nil {
			return &proxy.ResponseBlock{
				StatusCode: res.StatusCode,
				ErrorCode:  res.ErrorCode,
				Message:    res.Message,
			}
		}
		return nil
	}))
	if err != nil {
		log.Fatalf("invalid upstream configuration: %v", err)
	}

	mux := http.NewServeMux()
	promMetrics := metrics.NewRecorder()
	mux.Handle("GET /metrics", promMetrics.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"service": "chamber",
		})
	})

	var pipeline http.Handler = mcpProxy

	if scClient != nil {
		pipeline = sidecar.SQLMiddleware(scClient, sidecarFailOpen, pipeline)
		log.Printf("Python guardrail sidecar enabled (SQL AST + ML injection + PII redaction)")
	}

	var jwtVerifier *auth.Verifier
	if jwtSecret := os.Getenv("CHAMBER_JWT_SECRET"); jwtSecret != "" {
		jwtAudience := os.Getenv("CHAMBER_JWT_AUDIENCE")
		var err error
		jwtVerifier, err = auth.NewVerifier(jwtSecret, jwtAudience)
		if err != nil {
			log.Fatalf("invalid JWT config: %v", err)
		}
	} else {
		log.Println("WARNING: CHAMBER_JWT_SECRET not set; running without JWT enforcement (dev mode only)")
	}

	hitlPatterns := strings.Split(envOrDefault("CHAMBER_HITL_TOOLS", "delete_*,drop_*,transfer_funds"), ",")
	hitlGate := hitl.NewGate(hitlStore, hitlPatterns, jwtVerifier != nil)
	var routeWrap func(http.Handler) http.Handler
	if jwtVerifier != nil {
		routeWrap = func(h http.Handler) http.Handler {
			return auth.Middleware(jwtVerifier, h)
		}
	}
	hitlGate.RegisterRoutes(mux, routeWrap)
	pipeline = hitlGate.Middleware(pipeline)

	if redisAddr := os.Getenv("CHAMBER_REDIS_ADDR"); redisAddr != "" {
		rdb := redis.NewClient(&redis.Options{Addr: redisAddr})
		defer func() { _ = rdb.Close() }()

		cbCfg := ratelimit.Config{
			MaxCalls:         envIntOrDefault("CHAMBER_BUDGET_MAX_CALLS", 20),
			Window:           time.Duration(envIntOrDefault("CHAMBER_BUDGET_WINDOW_SEC", 60)) * time.Second,
			FailureThreshold: envIntOrDefault("CHAMBER_FAILURE_THRESHOLD", 5),
			Cooldown:         time.Duration(envIntOrDefault("CHAMBER_COOLDOWN_SEC", 30)) * time.Second,
			FailOpen:         strings.EqualFold(envOrDefault("CHAMBER_REDIS_FAIL_OPEN", "false"), "true"),
		}
		cb := ratelimit.NewCircuitBreaker(rdb, cbCfg)
		pipeline = ratelimit.Middleware(cb, pipeline)
		log.Printf("Redis circuit breaker enabled at %s (max %d calls/%s)", redisAddr, cbCfg.MaxCalls, cbCfg.Window)
	}

	policyPath := envOrDefault("CHAMBER_POLICY_PATH", "policies/chamber.rego")
	opaEngine, err := policy.NewEngineFromFile(context.Background(), policyPath)
	if err != nil {
		log.Fatalf("failed to load OPA policy %q: %v", policyPath, err)
	}
	pipeline = policy.Middleware(opaEngine, pipeline)

	if auditLogger != nil {
		pipeline = storage.AuditMiddleware(auditLogger, pipeline)
	}

	if jwtVerifier != nil {
		pipeline = auth.Middleware(jwtVerifier, pipeline)
	}

	allowedOrigins := strings.Split(envOrDefault("CHAMBER_ALLOWED_ORIGINS", "http://localhost:3000"), ",")
	requireOrigin := strings.EqualFold(envOrDefault("CHAMBER_REQUIRE_ORIGIN", "false"), "true")

	guardedProxy := security.NewTransportGuard(pipeline, security.TransportConfig{
		AllowedOrigins: allowedOrigins,
		RequireOrigin:  requireOrigin,
	})

	// All other routes pass through metrics + CHAMBER's MCP security + proxy pipeline.
	mux.Handle("/", promMetrics.Middleware("/mcp", guardedProxy))

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       120 * time.Second,
		// Keep WriteTimeout unset so long-lived MCP SSE streams are not terminated mid-flight.
	}

	// Listen for Ctrl+C / SIGTERM so active MCP calls finish cleanly before exit.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("CHAMBER listening on %s -> upstream %s", listenAddr, upstreamURL)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server exited: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down CHAMBER gracefully...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Fatalf("graceful shutdown failed: %v", err)
	}
	log.Println("CHAMBER stopped cleanly")
}

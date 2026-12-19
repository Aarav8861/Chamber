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

	"github.com/Aarav8861/Chamber/internal/admin"
	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/Aarav8861/Chamber/internal/hitl"
	"github.com/Aarav8861/Chamber/internal/metrics"
	"github.com/Aarav8861/Chamber/internal/policy"
	"github.com/Aarav8861/Chamber/internal/proxy"
	"github.com/Aarav8861/Chamber/internal/ratelimit"
	"github.com/Aarav8861/Chamber/internal/router"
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
	var cpStore storage.ControlPlaneStore = storage.NewInMemoryControlPlaneStore()
	var auditLogger *storage.AuditLogger
	var pgPool *pgxpool.Pool

	if pgDSN := os.Getenv("CHAMBER_POSTGRES_DSN"); pgDSN != "" {
		pool, err := pgxpool.New(rootCtx, pgDSN)
		if err != nil {
			log.Fatalf("connect postgres: %v", err)
		}
		defer pool.Close()
		if err := storage.Migrate(rootCtx, pool); err != nil {
			log.Fatalf("migrate postgres schema: %v", err)
		}
		if err := storage.MigrateV2(rootCtx, pool); err != nil {
			log.Fatalf("migrate postgres v2 schema: %v", err)
		}
		pgPool = pool
		pinStore = storage.NewPostgresPinStore(pool)
		hitlStore = storage.NewPostgresHITLStore(pool)
		cpStore = storage.NewPostgresControlPlaneStore(pool)
		auditLogger = storage.NewAuditLogger(rootCtx, pool)
		log.Println("PostgreSQL persistence enabled (pins, audit_logs, hitl_approvals, mcp_servers, tenant_configs)")
	}

	manifestGuard := security.NewManifestGuard(pinStore)
	cachedCP := storage.NewCachedConfigStore(cpStore, 10*time.Second)

	var scClient *sidecar.Client
	sidecarFailOpen := strings.EqualFold(envOrDefault("CHAMBER_SIDECAR_FAIL_OPEN", "false"), "true")
	if sidecarURL := os.Getenv("CHAMBER_SIDECAR_URL"); sidecarURL != "" {
		scClient = sidecar.NewClient(sidecarURL)
	}

	inspector := func(ctx context.Context, serverKey string, body []byte) *proxy.ResponseBlock {
		if scClient != nil {
			var opts []sidecar.ResponseInspectOptions
			if id, ok := auth.IdentityFromContext(ctx); ok && id.TenantID != "" {
				if cfg, err := cachedCP.GetTenantConfig(ctx, id.TenantID); err == nil {
					pii := cfg.EnablePIIRedaction
					opts = append(opts, sidecar.ResponseInspectOptions{
						EnablePIIRedaction: &pii,
						InjectionThreshold: cfg.InjectionThreshold,
					})
				}
			}
			if dec := scClient.InspectResponse(ctx, body, sidecarFailOpen, opts...); dec != nil {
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
	}

	defaultProxy, err := proxy.New(upstreamURL, proxy.WithContextResponseInspector(inspector))
	if err != nil {
		log.Fatalf("invalid upstream configuration: %v", err)
	}

	multiRouter := router.NewMultiRouter(cachedCP, defaultProxy, inspector)

	mux := http.NewServeMux()
	promMetrics := metrics.NewRecorder()
	mux.Handle("GET /metrics", promMetrics.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"service": "chamber",
			"version": "2.0.0",
		})
	})

	var pipeline http.Handler = multiRouter

	if scClient != nil {
		sqlCfgFn := func(ctx context.Context, tenantID string) sidecar.SQLGuardRequestOptions {
			cfg, err := cachedCP.GetTenantConfig(ctx, tenantID)
			if err != nil {
				return sidecar.SQLGuardRequestOptions{}
			}
			var tables []string
			for _, t := range strings.Split(cfg.AllowedTables, ",") {
				if trimmed := strings.TrimSpace(t); trimmed != "" {
					tables = append(tables, trimmed)
				}
			}
			return sidecar.SQLGuardRequestOptions{
				TenantColumn:  cfg.TenantColumn,
				AllowedTables: tables,
				MaxLimit:      cfg.SQLMaxLimit,
			}
		}
		pipeline = sidecar.SQLMiddleware(scClient, sidecarFailOpen, pipeline, sqlCfgFn)
		log.Printf("Python guardrail sidecar enabled (SQL AST + hot-reload tenant config + ML injection + PII redaction)")
	}

	// Auth: prefer OAuth 2.1 JWKS (RS256/ES256) when CHAMBER_JWKS_URL is set, else HS256 JWT.
	var tokenVerifier auth.TokenVerifier
	if jwksURL := os.Getenv("CHAMBER_JWKS_URL"); jwksURL != "" {
		v, err := auth.NewJWKSVerifier(jwksURL, os.Getenv("CHAMBER_JWT_ISSUER"), os.Getenv("CHAMBER_JWT_AUDIENCE"))
		if err != nil {
			log.Fatalf("invalid JWKS config: %v", err)
		}
		tokenVerifier = v
		log.Printf("OAuth 2.1 JWKS verifier enabled (%s)", jwksURL)
	} else if jwtSecret := os.Getenv("CHAMBER_JWT_SECRET"); jwtSecret != "" {
		v, err := auth.NewVerifier(jwtSecret, os.Getenv("CHAMBER_JWT_AUDIENCE"))
		if err != nil {
			log.Fatalf("invalid JWT config: %v", err)
		}
		tokenVerifier = v
	} else {
		log.Println("WARNING: neither CHAMBER_JWKS_URL nor CHAMBER_JWT_SECRET set; dev mode only")
	}

	var routeWrap func(http.Handler) http.Handler
	if tokenVerifier != nil {
		routeWrap = func(h http.Handler) http.Handler {
			return auth.Middleware(tokenVerifier, h)
		}
	}

	adminSrv := admin.NewServer(cachedCP, multiRouter, pgPool, tokenVerifier != nil)
	adminSrv.RegisterRoutes(mux, routeWrap)

	hitlPatterns := strings.Split(envOrDefault("CHAMBER_HITL_TOOLS", "delete_*,drop_*,transfer_funds"), ",")
	hitlGate := hitl.NewGate(hitlStore, hitlPatterns, tokenVerifier != nil)
	hitlGate.SetPatternsProvider(func(ctx context.Context, tenantID string) []string {
		cfg, err := cachedCP.GetTenantConfig(ctx, tenantID)
		if err != nil || strings.TrimSpace(cfg.HITLTools) == "" {
			return nil
		}
		return strings.Split(cfg.HITLTools, ",")
	})
	if scClient != nil {
		hitlGate.SetRiskChecker(func(ctx context.Context, toolName string) (bool, string) {
			res, err := scClient.CheckRisk(ctx, toolName, "")
			if err != nil || !res.HighRisk {
				return false, ""
			}
			return true, "Layer-2 semantic risk scorer flagged " + toolName + " (reasons: " + strings.Join(res.Reasons, ",") + ")"
		})
	}
	if wh := os.Getenv("CHAMBER_HITL_WEBHOOK_URL"); wh != "" {
		hitlGate.SetWebhookURL(wh)
		log.Println("HITL webhook alerts enabled")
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
		cb.SetBudgetProvider(func(ctx context.Context, tenantID string) (int, time.Duration) {
			cfg, err := cachedCP.GetTenantConfig(ctx, tenantID)
			if err != nil {
				return 0, 0
			}
			return cfg.BudgetMaxCalls, time.Duration(cfg.BudgetWindowSec) * time.Second
		})
		pipeline = ratelimit.Middleware(cb, pipeline)
		log.Printf("Redis circuit breaker enabled at %s (default max %d calls/%s, live per-tenant hot-reload)", redisAddr, cbCfg.MaxCalls, cbCfg.Window)
	}

	policyPath := envOrDefault("CHAMBER_POLICY_PATH", "policies/chamber.rego")
	opaEngine, err := policy.NewEngineFromFile(context.Background(), policyPath)
	if err != nil {
		log.Fatalf("failed to load OPA policy %q: %v", policyPath, err)
	}
	adminSrv.SetOPAEngine(opaEngine)
	pipeline = policy.Middleware(opaEngine, pipeline)

	if auditLogger != nil {
		pipeline = storage.AuditMiddleware(auditLogger, pipeline)
	}

	if tokenVerifier != nil {
		pipeline = auth.Middleware(tokenVerifier, pipeline)
	}

	allowedOrigins := strings.Split(envOrDefault("CHAMBER_ALLOWED_ORIGINS", "http://localhost:3000"), ",")
	requireOrigin := strings.EqualFold(envOrDefault("CHAMBER_REQUIRE_ORIGIN", "false"), "true")

	guardedProxy := security.NewTransportGuard(pipeline, security.TransportConfig{
		AllowedOrigins: allowedOrigins,
		RequireOrigin:  requireOrigin,
	})

	// /mcp and /mcp/{server} pass through metrics + CHAMBER's full security pipeline.
	mux.Handle("/", promMetrics.Middleware("/mcp", guardedProxy))

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("CHAMBER v2.0 listening on %s -> default upstream %s", listenAddr, upstreamURL)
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

// Package storage adds PostgreSQL-backed dynamic MCP server registrations
// and hot-reloadable per-tenant configuration (no gateway restart required).
package storage

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// V2SchemaSQL creates tables for dynamic upstream MCP servers and live per-tenant configs.
const V2SchemaSQL = `
CREATE TABLE IF NOT EXISTS mcp_servers (
	name         TEXT PRIMARY KEY,
	upstream_url TEXT NOT NULL,
	enabled      BOOLEAN NOT NULL DEFAULT TRUE,
	created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenant_configs (
	tenant_id            TEXT PRIMARY KEY,
	budget_max_calls     INT NOT NULL DEFAULT 20,
	budget_window_sec    INT NOT NULL DEFAULT 60,
	hitl_tools           TEXT NOT NULL DEFAULT 'delete_*,drop_*,transfer_funds',
	sql_max_limit        INT NOT NULL DEFAULT 100,
	tenant_column        TEXT NOT NULL DEFAULT 'tenant_id',
	allowed_tables       TEXT NOT NULL DEFAULT '',
	enable_pii_redaction BOOLEAN NOT NULL DEFAULT TRUE,
	injection_threshold  DOUBLE PRECISION NOT NULL DEFAULT 0.65,
	updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
`

// MigrateV2 ensures v2.0 tables exist in PostgreSQL.
func MigrateV2(ctx context.Context, pool *pgxpool.Pool) error {
	opCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := pool.Exec(opCtx, V2SchemaSQL)
	return err
}

// MCPServer represents one dynamically registered upstream MCP server.
type MCPServer struct {
	Name        string    `json:"name"`
	UpstreamURL string    `json:"upstream_url"`
	Enabled     bool      `json:"enabled"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
}

// TenantConfig holds hot-reloadable security & guardrail parameters for one tenant.
type TenantConfig struct {
	TenantID           string    `json:"tenant_id"`
	BudgetMaxCalls     int       `json:"budget_max_calls"`
	BudgetWindowSec    int       `json:"budget_window_sec"`
	HITLTools          string    `json:"hitl_tools"`
	SQLMaxLimit        int       `json:"sql_max_limit"`
	TenantColumn       string    `json:"tenant_column"`
	AllowedTables      string    `json:"allowed_tables"`
	EnablePIIRedaction bool      `json:"enable_pii_redaction"`
	InjectionThreshold float64   `json:"injection_threshold"`
	UpdatedAt          time.Time `json:"updated_at,omitempty"`
}

// DefaultTenantConfig returns sensible enterprise defaults for any tenant without custom overrides.
func DefaultTenantConfig(tenantID string) TenantConfig {
	return TenantConfig{
		TenantID:           tenantID,
		BudgetMaxCalls:     20,
		BudgetWindowSec:    60,
		HITLTools:          "delete_*,drop_*,transfer_funds",
		SQLMaxLimit:        100,
		TenantColumn:       "tenant_id",
		AllowedTables:      "",
		EnablePIIRedaction: true,
		InjectionThreshold: 0.65,
	}
}

var ErrServerNotFound = errors.New("mcp server not found")

// ControlPlaneStore abstracts server registry & per-tenant config persistence.
type ControlPlaneStore interface {
	ListServers(ctx context.Context) ([]MCPServer, error)
	GetServer(ctx context.Context, name string) (MCPServer, error)
	UpsertServer(ctx context.Context, srv MCPServer) error
	DeleteServer(ctx context.Context, name string) error
	GetTenantConfig(ctx context.Context, tenantID string) (TenantConfig, error)
	UpsertTenantConfig(ctx context.Context, cfg TenantConfig) error
}

// InMemoryControlPlaneStore is a thread-safe store for local dev and unit tests.
type InMemoryControlPlaneStore struct {
	mu      sync.RWMutex
	servers map[string]MCPServer
	configs map[string]TenantConfig
}

// NewInMemoryControlPlaneStore creates an empty InMemoryControlPlaneStore.
func NewInMemoryControlPlaneStore() *InMemoryControlPlaneStore {
	return &InMemoryControlPlaneStore{
		servers: make(map[string]MCPServer),
		configs: make(map[string]TenantConfig),
	}
}

func (s *InMemoryControlPlaneStore) ListServers(_ context.Context) ([]MCPServer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]MCPServer, 0, len(s.servers))
	for _, srv := range s.servers {
		out = append(out, srv)
	}
	return out, nil
}

func (s *InMemoryControlPlaneStore) GetServer(_ context.Context, name string) (MCPServer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	srv, ok := s.servers[name]
	if !ok {
		return MCPServer{}, ErrServerNotFound
	}
	return srv, nil
}

func (s *InMemoryControlPlaneStore) UpsertServer(_ context.Context, srv MCPServer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	srv.UpdatedAt = time.Now()
	s.servers[srv.Name] = srv
	return nil
}

func (s *InMemoryControlPlaneStore) DeleteServer(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.servers, name)
	return nil
}

func (s *InMemoryControlPlaneStore) GetTenantConfig(_ context.Context, tenantID string) (TenantConfig, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if cfg, ok := s.configs[tenantID]; ok {
		return cfg, nil
	}
	return DefaultTenantConfig(tenantID), nil
}

func (s *InMemoryControlPlaneStore) UpsertTenantConfig(_ context.Context, cfg TenantConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg.UpdatedAt = time.Now()
	s.configs[cfg.TenantID] = cfg
	return nil
}

// PostgresControlPlaneStore persists dynamic MCP servers & per-tenant configs in PostgreSQL.
type PostgresControlPlaneStore struct {
	pool *pgxpool.Pool
}

// NewPostgresControlPlaneStore creates a PostgreSQL-backed ControlPlaneStore.
func NewPostgresControlPlaneStore(pool *pgxpool.Pool) *PostgresControlPlaneStore {
	return &PostgresControlPlaneStore{pool: pool}
}

func (s *PostgresControlPlaneStore) ListServers(ctx context.Context) ([]MCPServer, error) {
	opCtx, cancel := context.WithTimeout(ctx, dbOpTimeout)
	defer cancel()
	rows, err := s.pool.Query(opCtx, `SELECT name, upstream_url, enabled, updated_at FROM mcp_servers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []MCPServer
	for rows.Next() {
		var srv MCPServer
		if err := rows.Scan(&srv.Name, &srv.UpstreamURL, &srv.Enabled, &srv.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, srv)
	}
	return out, rows.Err()
}

func (s *PostgresControlPlaneStore) GetServer(ctx context.Context, name string) (MCPServer, error) {
	opCtx, cancel := context.WithTimeout(ctx, dbOpTimeout)
	defer cancel()
	var srv MCPServer
	err := s.pool.QueryRow(opCtx, `SELECT name, upstream_url, enabled, updated_at FROM mcp_servers WHERE name = $1`, name).
		Scan(&srv.Name, &srv.UpstreamURL, &srv.Enabled, &srv.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return MCPServer{}, ErrServerNotFound
	}
	return srv, err
}

func (s *PostgresControlPlaneStore) UpsertServer(ctx context.Context, srv MCPServer) error {
	opCtx, cancel := context.WithTimeout(ctx, dbOpTimeout)
	defer cancel()
	_, err := s.pool.Exec(opCtx, `
		INSERT INTO mcp_servers (name, upstream_url, enabled, updated_at)
		VALUES ($1, $2, $3, NOW())
		ON CONFLICT (name) DO UPDATE SET upstream_url = EXCLUDED.upstream_url, enabled = EXCLUDED.enabled, updated_at = NOW()
	`, srv.Name, srv.UpstreamURL, srv.Enabled)
	return err
}

func (s *PostgresControlPlaneStore) DeleteServer(ctx context.Context, name string) error {
	opCtx, cancel := context.WithTimeout(ctx, dbOpTimeout)
	defer cancel()
	_, err := s.pool.Exec(opCtx, `DELETE FROM mcp_servers WHERE name = $1`, name)
	return err
}

func (s *PostgresControlPlaneStore) GetTenantConfig(ctx context.Context, tenantID string) (TenantConfig, error) {
	opCtx, cancel := context.WithTimeout(ctx, dbOpTimeout)
	defer cancel()
	var cfg TenantConfig
	err := s.pool.QueryRow(opCtx, `
		SELECT tenant_id, budget_max_calls, budget_window_sec, hitl_tools, sql_max_limit, tenant_column, allowed_tables, enable_pii_redaction, injection_threshold, updated_at
		FROM tenant_configs WHERE tenant_id = $1
	`, tenantID).Scan(
		&cfg.TenantID, &cfg.BudgetMaxCalls, &cfg.BudgetWindowSec, &cfg.HITLTools,
		&cfg.SQLMaxLimit, &cfg.TenantColumn, &cfg.AllowedTables, &cfg.EnablePIIRedaction,
		&cfg.InjectionThreshold, &cfg.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultTenantConfig(tenantID), nil
	}
	return cfg, err
}

func (s *PostgresControlPlaneStore) UpsertTenantConfig(ctx context.Context, cfg TenantConfig) error {
	opCtx, cancel := context.WithTimeout(ctx, dbOpTimeout)
	defer cancel()
	_, err := s.pool.Exec(opCtx, `
		INSERT INTO tenant_configs (
			tenant_id, budget_max_calls, budget_window_sec, hitl_tools,
			sql_max_limit, tenant_column, allowed_tables, enable_pii_redaction, injection_threshold, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW())
		ON CONFLICT (tenant_id) DO UPDATE SET
			budget_max_calls = EXCLUDED.budget_max_calls,
			budget_window_sec = EXCLUDED.budget_window_sec,
			hitl_tools = EXCLUDED.hitl_tools,
			sql_max_limit = EXCLUDED.sql_max_limit,
			tenant_column = EXCLUDED.tenant_column,
			allowed_tables = EXCLUDED.allowed_tables,
			enable_pii_redaction = EXCLUDED.enable_pii_redaction,
			injection_threshold = EXCLUDED.injection_threshold,
			updated_at = NOW()
	`, cfg.TenantID, cfg.BudgetMaxCalls, cfg.BudgetWindowSec, cfg.HITLTools,
		cfg.SQLMaxLimit, cfg.TenantColumn, cfg.AllowedTables, cfg.EnablePIIRedaction, cfg.InjectionThreshold)
	return err
}

// ListAuditLogs returns the latest limit audit entries for export/dashboard viewing.
func ListAuditLogs(ctx context.Context, pool *pgxpool.Pool, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	opCtx, cancel := context.WithTimeout(ctx, dbOpTimeout)
	defer cancel()
	rows, err := pool.Query(opCtx, `
		SELECT tenant_id, subject, role, method, tool_name, decision, status_code, reason, latency_ms
		FROM audit_logs ORDER BY id DESC LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.TenantID, &e.Subject, &e.Role, &e.Method, &e.ToolName, &e.Decision, &e.StatusCode, &e.Reason, &e.LatencyMS); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// WriteJSON is a small helper for JSON responses.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

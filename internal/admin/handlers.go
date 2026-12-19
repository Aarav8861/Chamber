// Package admin exposes CHAMBER's v2.0 control-plane REST API for dynamic MCP server
// registration, hot-reloadable per-tenant configuration, and compliance audit export.
package admin

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/Aarav8861/Chamber/internal/router"
	"github.com/Aarav8861/Chamber/internal/storage"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Server serves /v1/admin/* endpoints.
type Server struct {
	store        storage.ControlPlaneStore
	router       *router.MultiRouter
	pool         *pgxpool.Pool
	requireAdmin bool
}

// NewServer constructs an admin API Server.
func NewServer(store storage.ControlPlaneStore, mr *router.MultiRouter, pool *pgxpool.Pool, requireAdmin bool) *Server {
	return &Server{store: store, router: mr, pool: pool, requireAdmin: requireAdmin}
}

func (s *Server) checkAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !s.requireAdmin {
		return true
	}
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok || id.Role != "admin" {
		storage.WriteJSON(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
		return false
	}
	return true
}

// RegisterRoutes mounts /v1/admin/* onto mux with optional auth wrapper.
func (s *Server) RegisterRoutes(mux *http.ServeMux, wrap func(http.Handler) http.Handler) {
	if wrap == nil {
		wrap = func(h http.Handler) http.Handler { return h }
	}

	mux.Handle("GET /v1/admin/servers", wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.checkAdmin(w, r) {
			return
		}
		servers, err := s.store.ListServers(r.Context())
		if err != nil {
			storage.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if servers == nil {
			servers = []storage.MCPServer{}
		}
		storage.WriteJSON(w, http.StatusOK, servers)
	})))

	mux.Handle("POST /v1/admin/servers", wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.checkAdmin(w, r) {
			return
		}
		var srv storage.MCPServer
		if err := json.NewDecoder(r.Body).Decode(&srv); err != nil {
			storage.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		srv.Name = strings.TrimSpace(srv.Name)
		srv.UpstreamURL = strings.TrimSpace(srv.UpstreamURL)
		if srv.Name == "" || srv.UpstreamURL == "" {
			storage.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "name and upstream_url are required"})
			return
		}
		if err := s.store.UpsertServer(r.Context(), srv); err != nil {
			storage.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if s.router != nil {
			s.router.Invalidate(srv.Name)
		}
		storage.WriteJSON(w, http.StatusOK, srv)
	})))

	mux.Handle("DELETE /v1/admin/servers/{name}", wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.checkAdmin(w, r) {
			return
		}
		name := r.PathValue("name")
		if err := s.store.DeleteServer(r.Context(), name); err != nil {
			storage.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if s.router != nil {
			s.router.Invalidate(name)
		}
		storage.WriteJSON(w, http.StatusOK, map[string]string{"deleted": name})
	})))

	mux.Handle("GET /v1/admin/config/{tenant}", wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.checkAdmin(w, r) {
			return
		}
		cfg, err := s.store.GetTenantConfig(r.Context(), r.PathValue("tenant"))
		if err != nil {
			storage.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		storage.WriteJSON(w, http.StatusOK, cfg)
	})))

	mux.Handle("PUT /v1/admin/config/{tenant}", wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.checkAdmin(w, r) {
			return
		}
		tenant := strings.TrimSpace(r.PathValue("tenant"))
		var cfg storage.TenantConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			storage.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		cfg.TenantID = tenant
		if cfg.SQLMaxLimit <= 0 {
			cfg.SQLMaxLimit = 100
		}
		if cfg.TenantColumn == "" {
			cfg.TenantColumn = "tenant_id"
		}
		if cfg.BudgetMaxCalls <= 0 {
			cfg.BudgetMaxCalls = 20
		}
		if cfg.BudgetWindowSec <= 0 {
			cfg.BudgetWindowSec = 60
		}
		if cfg.InjectionThreshold <= 0 || cfg.InjectionThreshold > 1 {
			cfg.InjectionThreshold = 0.65
		}
		if err := s.store.UpsertTenantConfig(r.Context(), cfg); err != nil {
			storage.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		storage.WriteJSON(w, http.StatusOK, cfg)
	})))

	mux.Handle("GET /v1/admin/audit/export", wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.checkAdmin(w, r) {
			return
		}
		if s.pool == nil {
			storage.WriteJSON(w, http.StatusOK, []storage.AuditEntry{})
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		entries, err := storage.ListAuditLogs(r.Context(), s.pool, limit)
		if err != nil {
			storage.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if strings.EqualFold(r.URL.Query().Get("format"), "csv") {
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="chamber-audit.csv"`)
			cw := csv.NewWriter(w)
			_ = cw.Write([]string{"tenant_id", "subject", "role", "method", "tool_name", "decision", "status_code", "reason", "latency_ms"})
			for _, e := range entries {
				_ = cw.Write([]string{e.TenantID, e.Subject, e.Role, e.Method, e.ToolName, e.Decision, strconv.Itoa(e.StatusCode), e.Reason, strconv.FormatFloat(e.LatencyMS, 'f', 2, 64)})
			}
			cw.Flush()
			return
		}
		storage.WriteJSON(w, http.StatusOK, entries)
	})))
}

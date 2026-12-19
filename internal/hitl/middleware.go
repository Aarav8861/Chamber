// Package hitl implements CHAMBER's async Human-in-the-Loop approval gate for high-risk MCP tools.
package hitl

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/Aarav8861/Chamber/internal/storage"
)

const (
	maxHITLBodyBytes   = 2 << 20 // 2 MiB
	defaultTicketTTL   = 15 * time.Minute
)

// Store abstracts HITL ticket persistence (InMemoryStore for dev/tests, PostgresHITLStore for prod).
type Store interface {
	CreatePending(ctx context.Context, ticket storage.ApprovalTicket) error
	Get(ctx context.Context, id string) (storage.ApprovalTicket, error)
	Decide(ctx context.Context, id string, approve bool, reviewer string) (storage.ApprovalTicket, error)
	ConsumeApproved(ctx context.Context, id, tenantID, subject, toolName, payloadHash string) error
}

// InMemoryStore is a thread-safe in-memory HITL Store for local development and tests.
type InMemoryStore struct {
	mu      sync.Mutex
	tickets map[string]storage.ApprovalTicket
	now     func() time.Time
}

// NewInMemoryStore creates an empty InMemoryStore.
func NewInMemoryStore() *InMemoryStore {
	return &InMemoryStore{
		tickets: make(map[string]storage.ApprovalTicket),
		now:     time.Now,
	}
}

// SetClock overrides the clock (used in tests for expiration verification).
func (s *InMemoryStore) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = fn
}

func (s *InMemoryStore) CreatePending(_ context.Context, ticket storage.ApprovalTicket) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ticket.Status = storage.StatusPending
	if ticket.ExpiresAt.IsZero() {
		ticket.ExpiresAt = s.now().Add(defaultTicketTTL)
	}
	s.tickets[ticket.ID] = ticket
	return nil
}

func (s *InMemoryStore) Get(_ context.Context, id string) (storage.ApprovalTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[id]
	if !ok {
		return storage.ApprovalTicket{}, storage.ErrApprovalNotFound
	}
	return t, nil
}

func (s *InMemoryStore) Decide(_ context.Context, id string, approve bool, reviewer string) (storage.ApprovalTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[id]
	if !ok || t.Status != storage.StatusPending || s.now().After(t.ExpiresAt) {
		return storage.ApprovalTicket{}, storage.ErrApprovalInvalid
	}
	if approve {
		t.Status = storage.StatusApproved
	} else {
		t.Status = storage.StatusDenied
	}
	t.ReviewedBy = reviewer
	s.tickets[id] = t
	return t, nil
}

func (s *InMemoryStore) ConsumeApproved(_ context.Context, id, tenantID, subject, toolName, payloadHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[id]
	if !ok {
		return storage.ErrApprovalInvalid
	}
	if t.Status != storage.StatusApproved ||
		s.now().After(t.ExpiresAt) ||
		t.TenantID != tenantID ||
		t.Subject != subject ||
		t.ToolName != toolName ||
		t.PayloadHash != payloadHash {
		return storage.ErrApprovalInvalid
	}
	t.Status = storage.StatusConsumed
	s.tickets[id] = t
	return nil
}

// RiskChecker evaluates unknown tools (Layer 2 semantic HITL) when Layer 1 patterns do not match.
type RiskChecker func(ctx context.Context, toolName string) (highRisk bool, reason string)

// Gate enforces human approval for high-risk tool patterns (Layer 1) and optional
// semantic risk scoring (Layer 2).
type Gate struct {
	store             Store
	highRiskPatterns  []string
	patternsProvider  func(ctx context.Context, tenantID string) []string
	riskChecker       RiskChecker
	requireAdmin      bool
	webhookURL        string
	webhookClient     *http.Client
	now               func() time.Time
}

// SetPatternsProvider supplies hot-reloaded per-tenant HITL tool patterns.
func (g *Gate) SetPatternsProvider(fn func(ctx context.Context, tenantID string) []string) {
	g.patternsProvider = fn
}

// SetRiskChecker enables Layer-2 AI/semantic risk detection for unknown tools.
func (g *Gate) SetRiskChecker(fn RiskChecker) {
	g.riskChecker = fn
}

// NewGate creates a HITL Gate backed by store.
func NewGate(store Store, highRiskPatterns []string, requireAdmin bool) *Gate {
	cleaned := make([]string, 0, len(highRiskPatterns))
	for _, p := range highRiskPatterns {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	return &Gate{
		store:            store,
		highRiskPatterns: cleaned,
		requireAdmin:     requireAdmin,
		webhookClient:    &http.Client{Timeout: 3 * time.Second},
		now:              time.Now,
	}
}

// SetWebhookURL enables async Slack/Teams/HTTP webhook notifications on HITL pauses.
func (g *Gate) SetWebhookURL(rawURL string) {
	g.webhookURL = strings.TrimSpace(rawURL)
}

func (g *Gate) notifyWebhook(ticket storage.ApprovalTicket) {
	if g.webhookURL == "" {
		return
	}
	go func() {
		payload, _ := json.Marshal(map[string]any{
			"event":       "chamber.hitl.pending",
			"approval_id": ticket.ID,
			"tenant_id":   ticket.TenantID,
			"subject":     ticket.Subject,
			"tool_name":   ticket.ToolName,
			"expires_at":  ticket.ExpiresAt,
			"text":        fmt.Sprintf("HITL approval required: tenant=%s user=%s tool=%s id=%s", ticket.TenantID, ticket.Subject, ticket.ToolName, ticket.ID),
		})
		req, err := http.NewRequest(http.MethodPost, g.webhookURL, bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := g.webhookClient.Do(req)
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()
}

// SetClock overrides the gate clock for ticket expiration tests.
func (g *Gate) SetClock(fn func() time.Time) {
	g.now = fn
}

func (g *Gate) requiresApproval(ctx context.Context, tenantID, toolName string) (bool, string) {
	patterns := g.highRiskPatterns
	if g.patternsProvider != nil {
		if dynamic := g.patternsProvider(ctx, tenantID); len(dynamic) > 0 {
			patterns = dynamic
		}
	}
	for _, pat := range patterns {
		if strings.HasSuffix(pat, "*") {
			if strings.HasPrefix(toolName, strings.TrimSuffix(pat, "*")) {
				return true, fmt.Sprintf("high-risk tool %q matched Layer-1 rule %q", toolName, pat)
			}
		} else if toolName == pat {
			return true, fmt.Sprintf("high-risk tool %q matched Layer-1 rule %q", toolName, pat)
		}
	}
	if g.riskChecker != nil {
		if risky, reason := g.riskChecker(ctx, toolName); risky {
			if reason == "" {
				reason = fmt.Sprintf("tool %q flagged by Layer-2 semantic risk scorer", toolName)
			}
			return true, reason
		}
	}
	return false, ""
}

func newApprovalID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "hitl_" + hex.EncodeToString(b[:])
}

func hashCallPayload(toolName string, args map[string]any) string {
	raw, _ := json.Marshal(map[string]any{
		"tool":      toolName,
		"arguments": args,
	})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type rpcToolCall struct {
	Method string `json:"method"`
	Params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	} `json:"params"`
}

// Middleware pauses high-risk tools/call requests with 202 Accepted until an admin approves
// and the exact same caller retries within TTL with X-Chamber-Approval-Id.
func (g *Gate) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || len(g.highRiskPatterns) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		limited := http.MaxBytesReader(w, r.Body, maxHITLBodyBytes)
		bodyBytes, err := io.ReadAll(limited)
		if err != nil {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
				"jsonrpc": "2.0",
				"error":   map[string]any{"code": -32600, "message": "request body too large or unreadable"},
			})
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

		needApproval, riskReason := g.requiresApproval(r.Context(), tenant, rpc.Params.Name)
		if !needApproval {
			next.ServeHTTP(w, r)
			return
		}

		payloadHash := hashCallPayload(rpc.Params.Name, rpc.Params.Arguments)
		approvalID := strings.TrimSpace(r.Header.Get("X-Chamber-Approval-Id"))

		if approvalID == "" {
			ticketID := newApprovalID()
			ticket := storage.ApprovalTicket{
				ID:          ticketID,
				TenantID:    tenant,
				Subject:     subject,
				ToolName:    rpc.Params.Name,
				PayloadHash: payloadHash,
				Status:      storage.StatusPending,
				Reason:      riskReason,
				ExpiresAt:   g.now().Add(defaultTicketTTL),
			}
			err := g.store.CreatePending(r.Context(), ticket)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{
					"jsonrpc": "2.0",
					"error":   map[string]any{"code": -32603, "message": "failed to create HITL approval ticket"},
				})
				return
			}
			g.notifyWebhook(ticket)

			writeJSON(w, http.StatusAccepted, map[string]any{
				"status":      "pending_approval",
				"approval_id": ticketID,
				"tool":        rpc.Params.Name,
				"approve_url": fmt.Sprintf("/v1/approvals/%s/approve", ticketID),
				"deny_url":    fmt.Sprintf("/v1/approvals/%s/deny", ticketID),
			})
			return
		}

		if err := g.store.ConsumeApproved(r.Context(), approvalID, tenant, subject, rpc.Params.Name, payloadHash); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"jsonrpc": "2.0",
				"error": map[string]any{
					"code":    -32025,
					"message": "HITL approval missing, expired, denied, already consumed, or caller/payload mismatch",
				},
			})
			return
		}

		next.ServeHTTP(w, r)
	})
}

// RegisterRoutes mounts GET/POST /v1/approvals/{id}... endpoints onto mux.
// Optional wrap (e.g. auth.Middleware) protects routes when JWT authentication is enabled.
func (g *Gate) RegisterRoutes(mux *http.ServeMux, wrap func(http.Handler) http.Handler) {
	if wrap == nil {
		wrap = func(h http.Handler) http.Handler { return h }
	}

	getHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ticket, err := g.store.Get(r.Context(), r.PathValue("id"))
		if errors.Is(err, storage.ErrApprovalNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "approval not found"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, ticket)
	})

	decide := func(approve bool) http.Handler {
		return wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, ok := auth.IdentityFromContext(r.Context())
			if g.requireAdmin && (!ok || id.Role != "admin") {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin role required to approve or deny HITL tickets"})
				return
			}
			// Enforce strict tenant isolation: Tenant A's admin cannot approve Tenant B's ticket.
			existing, err := g.store.Get(r.Context(), r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "approval not found"})
				return
			}
			if g.requireAdmin && id.TenantID != "" && existing.TenantID != "" && id.TenantID != existing.TenantID {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-tenant HITL approval denied"})
				return
			}
			reviewer := "admin"
			if ok && id.Subject != "" {
				reviewer = id.Subject
			}
			ticket, err := g.store.Decide(r.Context(), r.PathValue("id"), approve, reviewer)
			if err != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "approval not found, expired, or no longer pending"})
				return
			}
			writeJSON(w, http.StatusOK, ticket)
		}))
	}

	mux.Handle("GET /v1/approvals/{id}", wrap(getHandler))
	mux.Handle("POST /v1/approvals/{id}/approve", decide(true))
	mux.Handle("POST /v1/approvals/{id}/deny", decide(false))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

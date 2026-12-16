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

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/Aarav8861/Chamber/internal/storage"
)

const maxHITLBodyBytes = 2 << 20 // 2 MiB

// Store abstracts HITL ticket persistence (InMemoryStore for dev/tests, PostgresHITLStore for prod).
type Store interface {
	CreatePending(ctx context.Context, ticket storage.ApprovalTicket) error
	Get(ctx context.Context, id string) (storage.ApprovalTicket, error)
	Decide(ctx context.Context, id string, approve bool, reviewer string) (storage.ApprovalTicket, error)
	ConsumeApproved(ctx context.Context, id, tenantID, toolName, payloadHash string) error
}

// InMemoryStore is a thread-safe in-memory HITL Store for local development and tests.
type InMemoryStore struct {
	mu      sync.Mutex
	tickets map[string]storage.ApprovalTicket
}

// NewInMemoryStore creates an empty InMemoryStore.
func NewInMemoryStore() *InMemoryStore {
	return &InMemoryStore{tickets: make(map[string]storage.ApprovalTicket)}
}

func (s *InMemoryStore) CreatePending(_ context.Context, ticket storage.ApprovalTicket) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ticket.Status = storage.StatusPending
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
	if !ok || t.Status != storage.StatusPending {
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

func (s *InMemoryStore) ConsumeApproved(_ context.Context, id, tenantID, toolName, payloadHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[id]
	if !ok {
		return storage.ErrApprovalInvalid
	}
	if t.Status != storage.StatusApproved ||
		t.TenantID != tenantID ||
		t.ToolName != toolName ||
		t.PayloadHash != payloadHash {
		return storage.ErrApprovalInvalid
	}
	t.Status = storage.StatusConsumed
	s.tickets[id] = t
	return nil
}

// Gate enforces human approval for high-risk tool patterns (exact names or prefix* globs).
type Gate struct {
	store            Store
	highRiskPatterns []string
}

// NewGate creates a HITL Gate backed by store.
func NewGate(store Store, highRiskPatterns []string) *Gate {
	cleaned := make([]string, 0, len(highRiskPatterns))
	for _, p := range highRiskPatterns {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	return &Gate{store: store, highRiskPatterns: cleaned}
}

func (g *Gate) requiresApproval(toolName string) bool {
	for _, pat := range g.highRiskPatterns {
		if strings.HasSuffix(pat, "*") {
			if strings.HasPrefix(toolName, strings.TrimSuffix(pat, "*")) {
				return true
			}
		} else if toolName == pat {
			return true
		}
	}
	return false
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
// and the caller retries with X-Chamber-Approval-Id.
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

		if !g.requiresApproval(rpc.Params.Name) {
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

		payloadHash := hashCallPayload(rpc.Params.Name, rpc.Params.Arguments)
		approvalID := strings.TrimSpace(r.Header.Get("X-Chamber-Approval-Id"))

		if approvalID == "" {
			ticketID := newApprovalID()
			err := g.store.CreatePending(r.Context(), storage.ApprovalTicket{
				ID:          ticketID,
				TenantID:    tenant,
				Subject:     subject,
				ToolName:    rpc.Params.Name,
				PayloadHash: payloadHash,
				Status:      storage.StatusPending,
				Reason:      fmt.Sprintf("high-risk tool %q requires human approval", rpc.Params.Name),
			})
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{
					"jsonrpc": "2.0",
					"error":   map[string]any{"code": -32603, "message": "failed to create HITL approval ticket"},
				})
				return
			}

			writeJSON(w, http.StatusAccepted, map[string]any{
				"status":      "pending_approval",
				"approval_id": ticketID,
				"tool":        rpc.Params.Name,
				"approve_url": fmt.Sprintf("/v1/approvals/%s/approve", ticketID),
				"deny_url":    fmt.Sprintf("/v1/approvals/%s/deny", ticketID),
			})
			return
		}

		if err := g.store.ConsumeApproved(r.Context(), approvalID, tenant, rpc.Params.Name, payloadHash); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"jsonrpc": "2.0",
				"error": map[string]any{
					"code":    -32025,
					"message": "HITL approval missing, denied, already consumed, or payload mismatch",
				},
			})
			return
		}

		next.ServeHTTP(w, r)
	})
}

// RegisterRoutes mounts GET/POST /v1/approvals/{id}... endpoints onto mux.
func (g *Gate) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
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

	decide := func(approve bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			reviewer := "admin"
			if id, ok := auth.IdentityFromContext(r.Context()); ok && id.Subject != "" {
				reviewer = id.Subject
			}
			ticket, err := g.store.Decide(r.Context(), r.PathValue("id"), approve, reviewer)
			if err != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "approval not found or no longer pending"})
				return
			}
			writeJSON(w, http.StatusOK, ticket)
		}
	}

	mux.HandleFunc("POST /v1/approvals/{id}/approve", decide(true))
	mux.HandleFunc("POST /v1/approvals/{id}/deny", decide(false))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

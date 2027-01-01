// Package storage provides PostgreSQL-backed persistence for CHAMBER's manifest pins,
// non-blocking audit logs, and async Human-in-the-Loop (HITL) approval tickets.
package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const dbOpTimeout = 2 * time.Second

// SchemaSQL defines the PostgreSQL tables required by CHAMBER.
const SchemaSQL = `
CREATE TABLE IF NOT EXISTS manifest_pins (
	server_key  TEXT PRIMARY KEY,
	sha256_hash TEXT NOT NULL,
	updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id          BIGSERIAL PRIMARY KEY,
	tenant_id   TEXT NOT NULL,
	subject     TEXT NOT NULL,
	role        TEXT NOT NULL,
	method      TEXT NOT NULL,
	tool_name   TEXT NOT NULL,
	decision    TEXT NOT NULL,
	status_code INT NOT NULL,
	reason      TEXT NOT NULL,
	latency_ms  DOUBLE PRECISION NOT NULL,
	created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hitl_approvals (
	id           TEXT PRIMARY KEY,
	tenant_id    TEXT NOT NULL,
	subject      TEXT NOT NULL,
	tool_name    TEXT NOT NULL,
	payload_hash TEXT NOT NULL,
	status       TEXT NOT NULL,
	reason       TEXT NOT NULL,
	reviewed_by  TEXT NOT NULL DEFAULT '',
	expires_at   TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '15 minutes'),
	created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
`

// Migrate ensures all CHAMBER tables exist in PostgreSQL.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	opCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := pool.Exec(opCtx, SchemaSQL)
	return err
}

// PostgresPinStore persists approved SHA-256 manifest hashes across restarts and replicas.
type PostgresPinStore struct {
	pool *pgxpool.Pool
}

// NewPostgresPinStore wraps pool as a security.PinStore.
func NewPostgresPinStore(pool *pgxpool.Pool) *PostgresPinStore {
	return &PostgresPinStore{pool: pool}
}

func (s *PostgresPinStore) GetPin(serverKey string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), dbOpTimeout)
	defer cancel()

	var hash string
	err := s.pool.QueryRow(ctx, `SELECT sha256_hash FROM manifest_pins WHERE server_key = $1`, serverKey).Scan(&hash)
	if err != nil {
		return "", false
	}
	return hash, true
}

func (s *PostgresPinStore) SetPin(serverKey, sha256Hex string) {
	ctx, cancel := context.WithTimeout(context.Background(), dbOpTimeout)
	defer cancel()

	_, err := s.pool.Exec(ctx, `
		INSERT INTO manifest_pins (server_key, sha256_hash, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (server_key) DO UPDATE SET sha256_hash = EXCLUDED.sha256_hash, updated_at = NOW()
	`, serverKey, sha256Hex)
	if err != nil {
		log.Printf("warn: failed to persist manifest pin for %s: %v", serverKey, err)
	}
}

// AuditEntry represents one immutable security decision record.
type AuditEntry struct {
	TenantID   string
	Subject    string
	Role       string
	Method     string
	ToolName   string
	Decision   string
	StatusCode int
	Reason     string
	LatencyMS  float64
}

// AuditLogger writes AuditEntry records asynchronously so DB latency never stalls the proxy.
type AuditLogger struct {
	pool *pgxpool.Pool
	ch   chan AuditEntry
}

// NewAuditLogger starts a background worker writing queued entries to PostgreSQL.
func NewAuditLogger(ctx context.Context, pool *pgxpool.Pool) *AuditLogger {
	al := &AuditLogger{
		pool: pool,
		ch:   make(chan AuditEntry, 1024),
	}
	go al.worker(ctx)
	return al
}

// Log enqueues entry without blocking the caller; drops if the buffer is saturated.
func (a *AuditLogger) Log(entry AuditEntry) {
	select {
	case a.ch <- entry:
	default:
		log.Println("warn: audit log buffer full; dropping entry")
	}
}

func (a *AuditLogger) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-a.ch:
			opCtx, cancel := context.WithTimeout(context.Background(), dbOpTimeout)
			_, err := a.pool.Exec(opCtx, `
				INSERT INTO audit_logs (tenant_id, subject, role, method, tool_name, decision, status_code, reason, latency_ms)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			`, e.TenantID, e.Subject, e.Role, e.Method, e.ToolName, e.Decision, e.StatusCode, e.Reason, e.LatencyMS)
			cancel()
			if err != nil {
				log.Printf("warn: failed to write audit log: %v", err)
			}
		}
	}
}

type statusCapturingWriter struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingWriter) Write(p []byte) (int, error) {
	const maxCapture = 2048
	if w.buf.Len() < maxCapture {
		rem := maxCapture - w.buf.Len()
		if len(p) > rem {
			w.buf.Write(p[:rem])
		} else {
			w.buf.Write(p)
		}
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusCapturingWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func classifyAuditReason(status int, bodySnippet, method, path string) string {
	lower := strings.ToLower(bodySnippet)
	var code string
	switch status {
	case http.StatusUnauthorized:
		code = "AUTHENTICATION_REQUIRED"
	case http.StatusConflict:
		code = "MANIFEST_CHANGED"
	case http.StatusTooManyRequests:
		code = "RATE_LIMIT_EXCEEDED"
	case http.StatusAccepted:
		code = "APPROVAL_REQUIRED"
	case http.StatusBadRequest:
		code = "INVALID_REQUEST"
	case http.StatusForbidden:
		switch {
		case strings.Contains(lower, "consumed") || strings.Contains(lower, "replay"):
			code = "APPROVAL_ALREADY_CONSUMED"
		case strings.Contains(lower, "expired"):
			code = "APPROVAL_EXPIRED"
		case strings.Contains(lower, "approval") || strings.Contains(lower, "ticket"):
			code = "APPROVAL_VALIDATION_FAILED"
		case strings.Contains(lower, "sql") || strings.Contains(lower, "unicode") || strings.Contains(lower, "injection") || strings.Contains(lower, "redaction"):
			code = "DATA_POLICY_VIOLATION"
		default:
			code = "POLICY_DENIED"
		}
	default:
		if status >= http.StatusOK && status < http.StatusMultipleChoices {
			code = "REQUEST_ALLOWED"
		} else {
			code = http.StatusText(status)
		}
	}
	if path != "" {
		return code + " · " + method + " " + path
	}
	return code
}

// extractMCPTarget peeks at JSON-RPC bodies (without consuming r.Body) to record
// the real MCP method (e.g. tools/call) and tool name (e.g. delete_user) in audit_logs.
func extractMCPTarget(r *http.Request) (mcpMethod, toolName string) {
	if r.Method != http.MethodPost || r.Body == nil {
		return r.Method, r.URL.Path
	}
	const maxPeek = 2 << 20 // 2 MiB
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxPeek))
	if err != nil {
		return r.Method, r.URL.Path
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))

	var env struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || strings.TrimSpace(env.Method) == "" {
		return r.Method, r.URL.Path
	}
	mcpMethod = strings.TrimSpace(env.Method)
	toolName = strings.TrimSpace(env.Params.Name)
	if toolName == "" {
		toolName = mcpMethod
	}
	return mcpMethod, toolName
}

// AuditMiddleware asynchronously records every request's outcome, MCP tool, and latency to PostgreSQL.
func AuditMiddleware(logger *AuditLogger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		mcpMethod, toolName := extractMCPTarget(r)
		sw := &statusCapturingWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)

		id, _ := auth.IdentityFromContext(r.Context())
		decision := "ALLOW"
		if sw.status >= http.StatusBadRequest {
			decision = "BLOCK"
		} else if sw.status == http.StatusAccepted {
			decision = "HITL_PAUSE"
		}

		reason := classifyAuditReason(sw.status, sw.buf.String(), r.Method, r.URL.Path)

		logger.Log(AuditEntry{
			TenantID:   id.TenantID,
			Subject:    id.Subject,
			Role:       id.Role,
			Method:     mcpMethod,
			ToolName:   toolName,
			Decision:   decision,
			StatusCode: sw.status,
			Reason:     reason,
			LatencyMS:  float64(time.Since(start).Microseconds()) / 1000.0,
		})
	})
}

// ApprovalStatus represents the lifecycle state of a human-in-the-loop request.
type ApprovalStatus string

const (
	StatusPending  ApprovalStatus = "PENDING"
	StatusApproved ApprovalStatus = "APPROVED"
	StatusDenied   ApprovalStatus = "DENIED"
	StatusConsumed ApprovalStatus = "CONSUMED"
)

// ApprovalTicket stores one paused high-risk MCP tool call awaiting human review.
type ApprovalTicket struct {
	ID          string         `json:"id"`
	TenantID    string         `json:"tenant_id"`
	Subject     string         `json:"subject"`
	ToolName    string         `json:"tool_name"`
	PayloadHash string         `json:"payload_hash"`
	Status      ApprovalStatus `json:"status"`
	Reason      string         `json:"reason"`
	ReviewedBy  string         `json:"reviewed_by,omitempty"`
	ExpiresAt   time.Time      `json:"expires_at"`
}

var (
	ErrApprovalNotFound = errors.New("approval ticket not found")
	ErrApprovalInvalid  = errors.New("approval ticket not approved or mismatched")
)

// PostgresHITLStore persists HITL approval tickets in PostgreSQL.
type PostgresHITLStore struct {
	pool *pgxpool.Pool
}

// NewPostgresHITLStore wraps pool for HITL operations.
func NewPostgresHITLStore(pool *pgxpool.Pool) *PostgresHITLStore {
	return &PostgresHITLStore{pool: pool}
}

func (s *PostgresHITLStore) CreatePending(ctx context.Context, ticket ApprovalTicket) error {
	opCtx, cancel := context.WithTimeout(ctx, dbOpTimeout)
	defer cancel()
	_, err := s.pool.Exec(opCtx, `
		INSERT INTO hitl_approvals (id, tenant_id, subject, tool_name, payload_hash, status, reason, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, ticket.ID, ticket.TenantID, ticket.Subject, ticket.ToolName, ticket.PayloadHash, string(StatusPending), ticket.Reason, ticket.ExpiresAt)
	return err
}

func (s *PostgresHITLStore) Get(ctx context.Context, id string) (ApprovalTicket, error) {
	opCtx, cancel := context.WithTimeout(ctx, dbOpTimeout)
	defer cancel()

	var t ApprovalTicket
	var status string
	err := s.pool.QueryRow(opCtx, `
		SELECT id, tenant_id, subject, tool_name, payload_hash, status, reason, reviewed_by, expires_at
		FROM hitl_approvals WHERE id = $1
	`, id).Scan(&t.ID, &t.TenantID, &t.Subject, &t.ToolName, &t.PayloadHash, &status, &t.Reason, &t.ReviewedBy, &t.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalTicket{}, ErrApprovalNotFound
	}
	t.Status = ApprovalStatus(status)
	return t, err
}

func (s *PostgresHITLStore) Decide(ctx context.Context, id string, approve bool, reviewer string) (ApprovalTicket, error) {
	opCtx, cancel := context.WithTimeout(ctx, dbOpTimeout)
	defer cancel()

	newStatus := StatusDenied
	if approve {
		newStatus = StatusApproved
	}

	var t ApprovalTicket
	var status string
	err := s.pool.QueryRow(opCtx, `
		UPDATE hitl_approvals
		SET status = $2, reviewed_by = $3, updated_at = NOW()
		WHERE id = $1 AND status = 'PENDING' AND expires_at > NOW()
		RETURNING id, tenant_id, subject, tool_name, payload_hash, status, reason, reviewed_by, expires_at
	`, id, string(newStatus), reviewer).Scan(&t.ID, &t.TenantID, &t.Subject, &t.ToolName, &t.PayloadHash, &status, &t.Reason, &t.ReviewedBy, &t.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalTicket{}, ErrApprovalInvalid
	}
	t.Status = ApprovalStatus(status)
	return t, err
}

// ConsumeApproved atomically transitions an unexpired, matching APPROVED ticket to CONSUMED.
func (s *PostgresHITLStore) ConsumeApproved(ctx context.Context, id, tenantID, subject, toolName, payloadHash string) error {
	opCtx, cancel := context.WithTimeout(ctx, dbOpTimeout)
	defer cancel()

	tag, err := s.pool.Exec(opCtx, `
		UPDATE hitl_approvals
		SET status = 'CONSUMED', updated_at = NOW()
		WHERE id = $1 AND tenant_id = $2 AND subject = $3 AND tool_name = $4 AND payload_hash = $5
		  AND status = 'APPROVED' AND expires_at > NOW()
	`, id, tenantID, subject, toolName, payloadHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrApprovalInvalid
	}
	return nil
}

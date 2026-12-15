// Package sidecar connects the Go proxy to CHAMBER's Python AST/ML guardrail service.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Aarav8861/Chamber/internal/auth"
)

const (
	defaultSidecarTimeout = 250 * time.Millisecond
	maxSidecarBodyBytes   = 2 << 20 // 2 MiB
)

// Client calls the Python guardrail sidecar over HTTP/JSON with strict timeouts.
type Client struct {
	baseURL string
	http    *http.Client
}

// NewClient constructs a sidecar Client targeting baseURL (e.g., "http://localhost:8090")
// with a dedicated connection pool tuned for high-concurrency sidecar calls.
func NewClient(baseURL string) *Client {
	transport := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 50,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		http: &http.Client{
			Timeout:   defaultSidecarTimeout,
			Transport: transport,
		},
	}
}

// SQLGuardResponse mirrors POST /v1/guard/sql.
type SQLGuardResponse struct {
	Allowed   bool   `json:"allowed"`
	SafeSQL   string `json:"safe_sql"`
	Rewritten bool   `json:"rewritten"`
	Reason    string `json:"reason"`
}

// InjectionResponse mirrors POST /v1/guard/injection.
type InjectionResponse struct {
	IsInjection bool     `json:"is_injection"`
	Score       float64  `json:"score"`
	Backend     string   `json:"backend"`
	Reasons     []string `json:"reasons"`
}

// RedactResponse mirrors POST /v1/guard/redact.
type RedactResponse struct {
	Text           string   `json:"text"`
	RedactedTypes  []string `json:"redacted_types"`
	RedactionCount int      `json:"redaction_count"`
}

func (c *Client) postJSON(ctx context.Context, path string, reqBody, out any) error {
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusBadRequest {
		return fmt.Errorf("sidecar %s returned status %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// GuardSQL asks the Python sqlglot engine to validate and tenant-isolate rawSQL.
func (c *Client) GuardSQL(ctx context.Context, rawSQL, tenantID string) (SQLGuardResponse, error) {
	var out SQLGuardResponse
	err := c.postJSON(ctx, "/v1/guard/sql", map[string]string{
		"sql":       rawSQL,
		"tenant_id": tenantID,
	}, &out)
	return out, err
}

// CheckInjection asks the Python classifier whether text contains prompt injection.
func (c *Client) CheckInjection(ctx context.Context, text string) (InjectionResponse, error) {
	var out InjectionResponse
	err := c.postJSON(ctx, "/v1/guard/injection", map[string]string{"text": text}, &out)
	return out, err
}

// RedactText asks the Python redactor to scrub PII/secrets from text.
func (c *Client) RedactText(ctx context.Context, text string) (RedactResponse, error) {
	var out RedactResponse
	err := c.postJSON(ctx, "/v1/guard/redact", map[string]string{"text": text}, &out)
	return out, err
}

// ResponseDecision describes whether an upstream JSON response should be blocked or rewritten.
type ResponseDecision struct {
	Blocked      bool
	StatusCode   int
	ErrorCode    int
	Message      string
	ModifiedBody []byte
}

// InspectResponse runs ML prompt-injection detection on tools/list responses and
// PII/secret redaction on tool execution results.
func (c *Client) InspectResponse(ctx context.Context, body []byte, failOpen bool) *ResponseDecision {
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil
	}
	resultObj, _ := parsed["result"].(map[string]any)
	if resultObj == nil {
		return nil
	}

	// 1. If tools/list response, run ML prompt-injection classifier on tool metadata.
	if tools, hasTools := resultObj["tools"]; hasTools {
		toolJSON, _ := json.Marshal(tools)
		inj, err := c.CheckInjection(ctx, string(toolJSON))
		if err != nil {
			if failOpen {
				return nil
			}
			return &ResponseDecision{
				Blocked:    true,
				StatusCode: http.StatusServiceUnavailable,
				ErrorCode:  -32021,
				Message:    "injection classifier unavailable (fail-closed)",
			}
		}
		if inj.IsInjection {
			return &ResponseDecision{
				Blocked:    true,
				StatusCode: http.StatusForbidden,
				ErrorCode:  -32021,
				Message:    fmt.Sprintf("ML prompt-injection detected (score=%.2f, reasons=%v)", inj.Score, inj.Reasons),
			}
		}
		return nil
	}

	// 2. For tool outputs, scrub leaked secrets/PII before entering LLM context.
	redacted, err := c.RedactText(ctx, string(body))
	if err != nil {
		if failOpen {
			return nil
		}
		return &ResponseDecision{
			Blocked:    true,
			StatusCode: http.StatusServiceUnavailable,
			ErrorCode:  -32024,
			Message:    "PII redactor unavailable (fail-closed)",
		}
	}
	if redacted.RedactionCount > 0 {
		return &ResponseDecision{
			ModifiedBody: []byte(redacted.Text),
		}
	}
	return nil
}

// SQLMiddleware inspects and rewrites SQL arguments inside tools/call payloads before forwarding.
func SQLMiddleware(client *Client, failOpen bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}

		limited := http.MaxBytesReader(w, r.Body, maxSidecarBodyBytes)
		bodyBytes, err := io.ReadAll(limited)
		if err != nil {
			writeSidecarError(w, http.StatusRequestEntityTooLarge, -32600, "request body too large or unreadable")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

		var envelope map[string]any
		if err := json.Unmarshal(bodyBytes, &envelope); err != nil {
			next.ServeHTTP(w, r)
			return
		}
		if method, _ := envelope["method"].(string); method != "tools/call" {
			next.ServeHTTP(w, r)
			return
		}

		params, _ := envelope["params"].(map[string]any)
		args, _ := params["arguments"].(map[string]any)
		if args == nil {
			next.ServeHTTP(w, r)
			return
		}

		sqlKey := ""
		rawSQL := ""
		for _, candidate := range []string{"sql", "query"} {
			if val, ok := args[candidate].(string); ok && strings.TrimSpace(val) != "" {
				sqlKey = candidate
				rawSQL = val
				break
			}
		}
		if sqlKey == "" {
			next.ServeHTTP(w, r)
			return
		}

		id, _ := auth.IdentityFromContext(r.Context())
		tenantID := id.TenantID
		if tenantID == "" {
			tenantID = "default"
		}

		res, err := client.GuardSQL(r.Context(), rawSQL, tenantID)
		if err != nil {
			if failOpen {
				next.ServeHTTP(w, r)
				return
			}
			writeSidecarError(w, http.StatusServiceUnavailable, -32023, "guardrail sidecar unavailable (fail-closed)")
			return
		}
		if !res.Allowed {
			writeSidecarError(w, http.StatusForbidden, -32023, fmt.Sprintf("SQL guardrail blocked: %s", res.Reason))
			return
		}

		if res.Rewritten && res.SafeSQL != "" {
			args[sqlKey] = res.SafeSQL
			updatedBody, err := json.Marshal(envelope)
			if err != nil {
				writeSidecarError(w, http.StatusInternalServerError, -32603, "failed to serialize rewritten SQL payload")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(updatedBody))
			r.ContentLength = int64(len(updatedBody))
		}

		next.ServeHTTP(w, r)
	})
}

func writeSidecarError(w http.ResponseWriter, status int, code int, msg string) {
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

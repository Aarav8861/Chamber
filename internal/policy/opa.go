// Package policy embeds Open Policy Agent (OPA) for sub-millisecond in-process authorization.
package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/open-policy-agent/opa/v1/rego"
)

const (
	maxPolicyBodyBytes = 2 << 20 // 2 MiB
	opaEvalTimeout     = 50 * time.Millisecond
)

// Engine evaluates MCP requests against a pre-compiled Rego policy.
type Engine struct {
	query rego.PreparedEvalQuery
}

// NewEngineFromFile compiles the Rego policy at regoPath once at startup.
func NewEngineFromFile(ctx context.Context, regoPath string) (*Engine, error) {
	src, err := os.ReadFile(regoPath)
	if err != nil {
		return nil, fmt.Errorf("read rego file %q: %w", regoPath, err)
	}
	return NewEngine(ctx, string(src))
}

// NewEngine compiles a Rego policy string once into a PreparedEvalQuery for fast evaluation.
// Dangerous built-ins such as http.send are disabled to prevent policy-level SSRF.
func NewEngine(ctx context.Context, regoModule string) (*Engine, error) {
	prepared, err := rego.New(
		rego.Query("data.chamber.authz.allow"),
		rego.Module("chamber.rego", regoModule),
		rego.UnsafeBuiltins(map[string]struct{}{
			"http.send": {},
		}),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("compile rego policy: %w", err)
	}
	return &Engine{query: prepared}, nil
}

// Input represents the structured context passed into OPA for every request.
type Input struct {
	Identity  auth.Identity  `json:"identity"`
	Method    string         `json:"method"`
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

// Allow evaluates the policy for input within opaEvalTimeout and returns true only if OPA evaluates to boolean true.
func (e *Engine) Allow(ctx context.Context, input Input) (bool, error) {
	evalCtx, cancel := context.WithTimeout(ctx, opaEvalTimeout)
	defer cancel()

	rs, err := e.query.Eval(evalCtx, rego.EvalInput(input))
	if err != nil {
		return false, err
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return false, nil
	}
	allowed, ok := rs[0].Expressions[0].Value.(bool)
	return ok && allowed, nil
}

type rpcRequest struct {
	Method string `json:"method"`
	Params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	} `json:"params"`
}

// Middleware enforces OPA authorization on POST JSON-RPC requests.
func Middleware(engine *Engine, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}

		limited := http.MaxBytesReader(w, r.Body, maxPolicyBodyBytes)
		bodyBytes, err := io.ReadAll(limited)
		if err != nil {
			writePolicyError(w, http.StatusRequestEntityTooLarge, -32600, "request body too large or unreadable")
			return
		}
		// Restore r.Body so downstream handlers/proxy can read it.
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

		var rpc rpcRequest
		if err := json.Unmarshal(bodyBytes, &rpc); err != nil {
			writePolicyError(w, http.StatusBadRequest, -32700, "invalid JSON-RPC payload")
			return
		}

		id, _ := auth.IdentityFromContext(r.Context())
		allowed, err := engine.Allow(r.Context(), Input{
			Identity:  id,
			Method:    rpc.Method,
			Tool:      rpc.Params.Name,
			Arguments: rpc.Params.Arguments,
		})
		if err != nil {
			writePolicyError(w, http.StatusInternalServerError, -32603, "policy evaluation error")
			return
		}
		if !allowed {
			writePolicyError(w, http.StatusForbidden, -32003,
				fmt.Sprintf("blocked by OPA policy: role=%q cannot call method=%q tool=%q", id.Role, rpc.Method, rpc.Params.Name))
			return
		}

		next.ServeHTTP(w, r)
	})
}

func writePolicyError(w http.ResponseWriter, status int, code int, msg string) {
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

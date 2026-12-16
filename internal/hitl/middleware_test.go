package hitl_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/Aarav8861/Chamber/internal/hitl"
)

func TestHITLPauseApproveExecuteAndPreventReplay(t *testing.T) {
	store := hitl.NewInMemoryStore()
	gate := hitl.NewGate(store, []string{"delete_*", "transfer_funds"})

	mux := http.NewServeMux()
	gate.RegisterRoutes(mux)

	executed := 0
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		executed++
		w.WriteHeader(http.StatusOK)
	})
	guarded := gate.Middleware(downstream)

	// 1. Safe tool (read_weather) bypasses HITL immediately.
	safeReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_weather","arguments":{"city":"BLR"}}}`))
	safeRec := httptest.NewRecorder()
	guarded.ServeHTTP(safeRec, safeReq)
	if safeRec.Code != http.StatusOK || executed != 1 {
		t.Fatalf("expected safe tool to pass immediately (200), got %d", safeRec.Code)
	}

	// 2. High-risk tool (delete_user) pauses with 202 Accepted and issues approval_id.
	riskPayload := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_user","arguments":{"user_id":"42"}}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(riskPayload))
	req = req.WithContext(auth.WithIdentity(req.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for high-risk tool, got %d (%s)", rec.Code, rec.Body.String())
	}
	var pauseResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &pauseResp)
	approvalID := pauseResp["approval_id"].(string)

	// 3. Retrying BEFORE admin approves is rejected (403).
	retryEarly := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(riskPayload))
	retryEarly = retryEarly.WithContext(auth.WithIdentity(retryEarly.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	retryEarly.Header.Set("X-Chamber-Approval-Id", approvalID)
	earlyRec := httptest.NewRecorder()
	guarded.ServeHTTP(earlyRec, retryEarly)
	if earlyRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before approval, got %d", earlyRec.Code)
	}

	// 4. Admin approves via POST /v1/approvals/{id}/approve.
	approveReq := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approvalID+"/approve", nil)
	approveRec := httptest.NewRecorder()
	mux.ServeHTTP(approveRec, approveReq)
	if approveRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on approve, got %d (%s)", approveRec.Code, approveRec.Body.String())
	}

	// 5. Payload-swap attack (approved for user_id=42, attacker sends user_id=99) -> BLOCKED (403)!
	swappedPayload := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_user","arguments":{"user_id":"99"}}}`
	swapReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(swappedPayload))
	swapReq = swapReq.WithContext(auth.WithIdentity(swapReq.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	swapReq.Header.Set("X-Chamber-Approval-Id", approvalID)
	swapRec := httptest.NewRecorder()
	guarded.ServeHTTP(swapRec, swapReq)
	if swapRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on payload swap attack, got %d", swapRec.Code)
	}

	// 6. Exact matching retry executes cleanly (200 OK).
	execReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(riskPayload))
	execReq = execReq.WithContext(auth.WithIdentity(execReq.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	execReq.Header.Set("X-Chamber-Approval-Id", approvalID)
	execRec := httptest.NewRecorder()
	guarded.ServeHTTP(execRec, execReq)
	if execRec.Code != http.StatusOK || executed != 2 {
		t.Fatalf("expected 200 OK on approved exact retry, got %d", execRec.Code)
	}

	// 7. Replay attack with the same approval_id -> BLOCKED (403, already CONSUMED)!
	replayReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(riskPayload))
	replayReq = replayReq.WithContext(auth.WithIdentity(replayReq.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	replayReq.Header.Set("X-Chamber-Approval-Id", approvalID)
	replayRec := httptest.NewRecorder()
	guarded.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on replay of consumed approval, got %d", replayRec.Code)
	}
}

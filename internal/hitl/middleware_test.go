package hitl_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Aarav8861/Chamber/internal/auth"
	"github.com/Aarav8861/Chamber/internal/hitl"
)

func TestHITLPauseApproveExecuteAndPreventReplay(t *testing.T) {
	fakeNow := time.Unix(1_700_000_000, 0)
	store := hitl.NewInMemoryStore()
	store.SetClock(func() time.Time { return fakeNow })

	gate := hitl.NewGate(store, []string{"delete_*", "transfer_funds"}, true)
	gate.SetClock(func() time.Time { return fakeNow })

	mux := http.NewServeMux()
	gate.RegisterRoutes(mux, nil)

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

	// 3. Non-admin trying to self-approve is rejected with 403 Forbidden.
	nonAdminApprove := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approvalID+"/approve", nil)
	nonAdminApprove = nonAdminApprove.WithContext(auth.WithIdentity(nonAdminApprove.Context(), auth.Identity{Subject: "u1", Role: "engineer", TenantID: "acme"}))
	nonAdminRec := httptest.NewRecorder()
	mux.ServeHTTP(nonAdminRec, nonAdminApprove)
	if nonAdminRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when non-admin tries to approve, got %d", nonAdminRec.Code)
	}

	// 3b. Cross-tenant admin (beta-corp admin) trying to approve acme's ticket -> BLOCKED (403)!
	crossTenantApprove := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approvalID+"/approve", nil)
	crossTenantApprove = crossTenantApprove.WithContext(auth.WithIdentity(crossTenantApprove.Context(), auth.Identity{Subject: "other-admin", Role: "admin", TenantID: "beta-corp"}))
	crossTenantRec := httptest.NewRecorder()
	mux.ServeHTTP(crossTenantRec, crossTenantApprove)
	if crossTenantRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-tenant admin approval, got %d", crossTenantRec.Code)
	}

	// 4. Admin approves via POST /v1/approvals/{id}/approve.
	approveReq := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approvalID+"/approve", nil)
	approveReq = approveReq.WithContext(auth.WithIdentity(approveReq.Context(), auth.Identity{Subject: "sec-admin", Role: "admin", TenantID: "acme"}))
	approveRec := httptest.NewRecorder()
	mux.ServeHTTP(approveRec, approveReq)
	if approveRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on admin approve, got %d (%s)", approveRec.Code, approveRec.Body.String())
	}

	// 5. Another user (u2) trying to steal u1's approval_id -> BLOCKED (403)!
	stolenReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(riskPayload))
	stolenReq = stolenReq.WithContext(auth.WithIdentity(stolenReq.Context(), auth.Identity{Subject: "u2", TenantID: "acme"}))
	stolenReq.Header.Set("X-Chamber-Approval-Id", approvalID)
	stolenRec := httptest.NewRecorder()
	guarded.ServeHTTP(stolenRec, stolenReq)
	if stolenRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when different subject tries to consume ticket, got %d", stolenRec.Code)
	}

	// 6. Payload-swap attack (approved for user_id=42, attacker sends user_id=99) -> BLOCKED (403)!
	swappedPayload := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_user","arguments":{"user_id":"99"}}}`
	swapReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(swappedPayload))
	swapReq = swapReq.WithContext(auth.WithIdentity(swapReq.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	swapReq.Header.Set("X-Chamber-Approval-Id", approvalID)
	swapRec := httptest.NewRecorder()
	guarded.ServeHTTP(swapRec, swapReq)
	if swapRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on payload swap attack, got %d", swapRec.Code)
	}

	// 7. Exact matching retry executes cleanly (200 OK).
	execReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(riskPayload))
	execReq = execReq.WithContext(auth.WithIdentity(execReq.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	execReq.Header.Set("X-Chamber-Approval-Id", approvalID)
	execRec := httptest.NewRecorder()
	guarded.ServeHTTP(execRec, execReq)
	if execRec.Code != http.StatusOK || executed != 2 {
		t.Fatalf("expected 200 OK on approved exact retry, got %d", execRec.Code)
	}

	// 8. Replay attack with the same approval_id -> BLOCKED (403, already CONSUMED)!
	replayReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(riskPayload))
	replayReq = replayReq.WithContext(auth.WithIdentity(replayReq.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	replayReq.Header.Set("X-Chamber-Approval-Id", approvalID)
	replayRec := httptest.NewRecorder()
	guarded.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on replay of consumed approval, got %d", replayRec.Code)
	}

	// 9. Expired ticket (16 minutes later past 15m TTL) -> BLOCKED (403)!
	req2 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(riskPayload))
	req2 = req2.WithContext(auth.WithIdentity(req2.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	rec2 := httptest.NewRecorder()
	guarded.ServeHTTP(rec2, req2)
	var pause2 map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &pause2)
	id2 := pause2["approval_id"].(string)

	app2 := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+id2+"/approve", nil)
	app2 = app2.WithContext(auth.WithIdentity(app2.Context(), auth.Identity{Subject: "sec-admin", Role: "admin", TenantID: "acme"}))
	mux.ServeHTTP(httptest.NewRecorder(), app2)

	fakeNow = fakeNow.Add(16 * time.Minute)
	expReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(riskPayload))
	expReq = expReq.WithContext(auth.WithIdentity(expReq.Context(), auth.Identity{Subject: "u1", TenantID: "acme"}))
	expReq.Header.Set("X-Chamber-Approval-Id", id2)
	expRec := httptest.NewRecorder()
	guarded.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for expired HITL ticket, got %d", expRec.Code)
	}
}

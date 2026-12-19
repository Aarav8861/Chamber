package router_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Aarav8861/Chamber/internal/proxy"
	"github.com/Aarav8861/Chamber/internal/router"
	"github.com/Aarav8861/Chamber/internal/storage"
)

func TestMultiRouterRoutesDynamicallyAndSupportsDefaultFallback(t *testing.T) {
	defaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server":"default"}`))
	}))
	defer defaultSrv.Close()

	githubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server":"github"}`))
	}))
	defer githubSrv.Close()

	store := storage.NewInMemoryControlPlaneStore()
	_ = store.UpsertServer(t.Context(), storage.MCPServer{
		Name:        "github",
		UpstreamURL: githubSrv.URL,
		Enabled:     true,
	})

	defProxy, err := proxy.New(defaultSrv.URL)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	mr := router.NewMultiRouter(store, defProxy, nil)

	// 1. /mcp -> default server
	rec1 := httptest.NewRecorder()
	mr.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{}`)))
	if rec1.Code != http.StatusOK || !bytes.Contains(rec1.Body.Bytes(), []byte(`"default"`)) {
		t.Fatalf("expected default server response, got %d %s", rec1.Code, rec1.Body.String())
	}

	// 2. /mcp/github -> dynamically registered github server
	rec2 := httptest.NewRecorder()
	mr.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/mcp/github", bytes.NewBufferString(`{}`)))
	if rec2.Code != http.StatusOK || !bytes.Contains(rec2.Body.Bytes(), []byte(`"github"`)) {
		t.Fatalf("expected github server response, got %d %s", rec2.Code, rec2.Body.String())
	}

	// 3. /mcp/unknown -> 404
	rec3 := httptest.NewRecorder()
	mr.ServeHTTP(rec3, httptest.NewRequest(http.MethodPost, "/mcp/unknown", bytes.NewBufferString(`{}`)))
	if rec3.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown server, got %d", rec3.Code)
	}
}

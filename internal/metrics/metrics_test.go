package metrics_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Aarav8861/Chamber/internal/metrics"
)

func TestRecorderExposesLowCardinalityPrometheusMetrics(t *testing.T) {
	rec := metrics.NewRecorder()

	okHandler := rec.Middleware("/mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	blockHandler := rec.Middleware("/mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))

	okHandler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp", nil))
	blockHandler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp", nil))

	metricsRec := httptest.NewRecorder()
	rec.Handler().ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from /metrics, got %d", metricsRec.Code)
	}

	body := metricsRec.Body.String()
	if !strings.Contains(body, `chamber_requests_total{decision="allow",route="/mcp",status_class="2xx"} 1`) {
		t.Fatalf("missing allow metric in /metrics output:\n%s", body)
	}
	if !strings.Contains(body, `chamber_requests_total{decision="block",route="/mcp",status_class="4xx"} 1`) {
		t.Fatalf("missing block metric in /metrics output:\n%s", body)
	}
	if !strings.Contains(body, "chamber_request_duration_seconds_bucket") {
		t.Fatalf("missing latency histogram in /metrics output")
	}
}

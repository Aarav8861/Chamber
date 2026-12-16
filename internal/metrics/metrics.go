// Package metrics exposes low-cardinality Prometheus metrics for CHAMBER.
package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Recorder tracks request counts and latency histograms without high-cardinality labels.
type Recorder struct {
	requests *prometheus.CounterVec
	latency  *prometheus.HistogramVec
	handler  http.Handler
}

// NewRecorder creates a Recorder registered against a dedicated Prometheus registry.
func NewRecorder() *Recorder {
	reg := prometheus.NewRegistry()
	reqs := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "chamber_requests_total",
			Help: "Total MCP HTTP requests processed by CHAMBER.",
		},
		[]string{"route", "status_class", "decision"},
	)
	lat := prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "chamber_request_duration_seconds",
			Help:    "End-to-end CHAMBER gateway latency in seconds.",
			Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0},
		},
		[]string{"route", "decision"},
	)
	reg.MustRegister(reqs, lat)

	return &Recorder{
		requests: reqs,
		latency:  lat,
		handler:  promhttp.HandlerFor(reg, promhttp.HandlerOpts{}),
	}
}

// Handler returns the HTTP handler serving Prometheus /metrics.
func (r *Recorder) Handler() http.Handler {
	return r.handler
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func classifyStatus(code int) (class string, decision string) {
	class = strconv.Itoa(code/100) + "xx"
	switch {
	case code == http.StatusAccepted:
		return class, "hitl_pause"
	case code >= http.StatusBadRequest:
		return class, "block"
	default:
		return class, "allow"
	}
}

// Middleware instruments wrapped handlers using a fixed route label to prevent cardinality explosion.
func (r *Recorder) Middleware(routeLabel string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, req)

		statusClass, decision := classifyStatus(sw.status)
		r.requests.WithLabelValues(routeLabel, statusClass, decision).Inc()
		r.latency.WithLabelValues(routeLabel, decision).Observe(time.Since(start).Seconds())
	})
}

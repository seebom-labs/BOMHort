package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/metrics"
)

func TestMetricsMiddlewareRecordsAuth401AndSupportsFlusher(t *testing.T) {
	m := metrics.New()
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())
	mux.HandleFunc("GET /api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(http.Flusher); !ok {
			t.Fatal("expected ResponseWriter to implement http.Flusher")
		}
		w.WriteHeader(http.StatusOK)
	})

	h := metricsMiddleware(m, authMiddleware(true, false, "secret", nil, nil, mux))

	// Unauthenticated request to /metrics should return 401 and be recorded.
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /metrics, got %d", rec.Code)
	}

	// Authenticated request to /api/v1/stream should pass Flusher check and return 200.
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/stream", nil)
	req2.Header.Set("Authorization", "Bearer secret")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/v1/stream, got %d", rec2.Code)
	}

	// Authenticated request to /metrics should expose the recorded 401 and 200.
	req3 := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req3.Header.Set("Authorization", "Bearer secret")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 for authenticated /metrics, got %d", rec3.Code)
	}
	body := rec3.Body.String()
	if !strings.Contains(body, `bomhort_http_requests_total{method="GET",route="unmatched",status="401"}`) &&
		!strings.Contains(body, `status="401"`) {
		t.Errorf("expected 401 metric in /metrics output, got:\n%s", body)
	}
}

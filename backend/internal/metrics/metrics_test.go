package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsHandlerExposesGoAndCustomMetrics(t *testing.T) {
	m := New()
	m.HTTPRequestsTotal.WithLabelValues("/api/v1/health", "GET", "200").Inc()
	m.HTTPRequestDuration.WithLabelValues("/api/v1/health", "GET", "200").Observe(0.01)
	m.UploadsTotal.WithLabelValues("cli", "default", "success").Inc()
	m.UploadBytesTotal.Add(1024)
	m.ClickHouseDuration.WithLabelValues("list_projects").Observe(0.05)
	m.IngestionQueueDepth.WithLabelValues("pending").Set(3)
	m.ParseDuration.WithLabelValues("spdx").Observe(0.12)
	m.ParseFailuresTotal.WithLabelValues("spdx", "invalid_json").Inc()
	m.OSVRequestsTotal.WithLabelValues("success").Inc()
	m.LastSuccessfulParseTS.Set(1700000000)
	m.S3ObjectsSeenTotal.WithLabelValues("sboms").Inc()
	m.S3EnqueuedTotal.WithLabelValues("sboms").Inc()
	m.S3SkippedTotal.WithLabelValues("already_seen").Inc()
	m.S3PollDuration.WithLabelValues("sboms").Observe(0.2)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	body := rec.Body.String()
	expected := []string{
		"go_goroutines",
		"process_cpu_seconds_total",
		"bomhort_http_requests_total",
		"bomhort_http_request_duration_seconds",
		"bomhort_uploads_total",
		"bomhort_upload_bytes_total",
		"bomhort_clickhouse_query_duration_seconds",
		"bomhort_ingestion_queue_depth",
		"bomhort_parse_duration_seconds",
		"bomhort_parse_failures_total",
		"bomhort_osv_requests_total",
		"bomhort_last_successful_parse_timestamp_seconds",
		"bomhort_s3_objects_seen_total",
		"bomhort_s3_enqueued_total",
		"bomhort_s3_skipped_total",
		"bomhort_s3_poll_duration_seconds",
	}
	for _, name := range expected {
		if !strings.Contains(body, name) {
			t.Errorf("expected metric %q in /metrics output", name)
		}
	}
}

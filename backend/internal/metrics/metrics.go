package metrics

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Metrics struct {
	Registry *prometheus.Registry

	HTTPRequestsTotal   *prometheus.CounterVec
	HTTPRequestDuration *prometheus.HistogramVec
	UploadsTotal        *prometheus.CounterVec
	UploadBytesTotal    prometheus.Counter
	ClickHouseDuration  *prometheus.HistogramVec

	IngestionQueueDepth   *prometheus.GaugeVec
	ParseDuration         *prometheus.HistogramVec
	ParseFailuresTotal    *prometheus.CounterVec
	OSVRequestsTotal      *prometheus.CounterVec
	LastSuccessfulParseTS prometheus.Gauge

	S3ObjectsSeenTotal *prometheus.CounterVec
	S3EnqueuedTotal    *prometheus.CounterVec
	S3SkippedTotal     *prometheus.CounterVec
	S3PollDuration     *prometheus.HistogramVec
}

func New() *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	m := &Metrics{
		Registry: reg,

		HTTPRequestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "bomhort_http_requests_total",
			Help: "Total number of HTTP requests handled by api-gateway.",
		}, []string{"route", "method", "status"}),

		HTTPRequestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "bomhort_http_request_duration_seconds",
			Help:    "HTTP request duration in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route", "method", "status"}),

		UploadsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "bomhort_uploads_total",
			Help: "Total number of SBOM uploads.",
		}, []string{"origin", "cluster", "result"}),

		UploadBytesTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "bomhort_upload_bytes_total",
			Help: "Total bytes of SBOM uploads received.",
		}),

		ClickHouseDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "bomhort_clickhouse_query_duration_seconds",
			Help:    "ClickHouse query duration in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"query"}),

		IngestionQueueDepth: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "bomhort_ingestion_queue_depth",
			Help: "Number of items in the ingestion queue by status.",
		}, []string{"status"}),

		ParseDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "bomhort_parse_duration_seconds",
			Help:    "SBOM parse duration in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"format"}),

		ParseFailuresTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "bomhort_parse_failures_total",
			Help: "Total number of SBOM parse failures.",
		}, []string{"format", "reason"}),

		OSVRequestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "bomhort_osv_requests_total",
			Help: "Total number of OSV API requests.",
		}, []string{"result"}),

		LastSuccessfulParseTS: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "bomhort_last_successful_parse_timestamp_seconds",
			Help: "Unix timestamp of the last successful SBOM parse.",
		}),

		S3ObjectsSeenTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "bomhort_s3_objects_seen_total",
			Help: "Total number of S3 objects seen by ingestion-watcher.",
		}, []string{"bucket"}),

		S3EnqueuedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "bomhort_s3_enqueued_total",
			Help: "Total number of S3 objects enqueued by ingestion-watcher.",
		}, []string{"bucket"}),

		S3SkippedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "bomhort_s3_skipped_total",
			Help: "Total number of S3 objects skipped by ingestion-watcher.",
		}, []string{"reason"}),

		S3PollDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "bomhort_s3_poll_duration_seconds",
			Help:    "S3 poll duration in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"bucket"}),
	}

	reg.MustRegister(
		m.HTTPRequestsTotal,
		m.HTTPRequestDuration,
		m.UploadsTotal,
		m.UploadBytesTotal,
		m.ClickHouseDuration,
		m.IngestionQueueDepth,
		m.ParseDuration,
		m.ParseFailuresTotal,
		m.OSVRequestsTotal,
		m.LastSuccessfulParseTS,
		m.S3ObjectsSeenTotal,
		m.S3EnqueuedTotal,
		m.S3SkippedTotal,
		m.S3PollDuration,
	)

	return m
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}

func (m *Metrics) ListenAndServe(ctx context.Context, addr string) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", m.Handler())

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

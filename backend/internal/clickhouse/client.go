package clickhouse

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/metrics"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// Client wraps the ClickHouse connection.
type Client struct {
	Conn driver.Conn

	archivedMu    sync.Mutex
	archivedCount uint64
	archivedAt    time.Time

	// archivedListMu serialises unscoped QueryArchivedPackages calls.
	archivedListMu sync.Mutex

	// registryStored holds the registry_license_cache values this client has
	// read or written (registry -> package -> spdx_id).
	registryStoredMu sync.Mutex
	registryStored   map[string]map[string]string
}

// buildTLSConfig creates a *tls.Config according to the ClickHouse configuration.
func buildTLSConfig(cfg *config.Config) (*tls.Config, error) {
	if err := cfg.ValidateClickHouseTLS(); err != nil {
		return nil, err
	}
	if !cfg.ClickHouseSecure {
		return nil, nil
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: cfg.ClickHouseSkipVerify,
		ServerName:         cfg.ClickHouseHost,
	}

	if cfg.ClickHouseCAFile != "" {
		caCert, err := os.ReadFile(cfg.ClickHouseCAFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read ClickHouse CA certificate file %s: %w", cfg.ClickHouseCAFile, err)
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("failed to parse ClickHouse CA certificate from %s", cfg.ClickHouseCAFile)
		}
		tlsConfig.RootCAs = caPool
	}

	if cfg.ClickHouseCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClickHouseCertFile, cfg.ClickHouseKeyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to load ClickHouse client cert/key pair (%s, %s): %w", cfg.ClickHouseCertFile, cfg.ClickHouseKeyFile, err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	return tlsConfig, nil
}

type metricsConn struct {
	driver.Conn
	m *metrics.Metrics
}

func (mc *metricsConn) Query(ctx context.Context, query string, args ...any) (driver.Rows, error) {
	start := time.Now()
	rows, err := mc.Conn.Query(ctx, query, args...)
	mc.m.ClickHouseDuration.WithLabelValues("query").Observe(time.Since(start).Seconds())
	return rows, err
}

func (mc *metricsConn) QueryRow(ctx context.Context, query string, args ...any) driver.Row {
	start := time.Now()
	row := mc.Conn.QueryRow(ctx, query, args...)
	mc.m.ClickHouseDuration.WithLabelValues("query_row").Observe(time.Since(start).Seconds())
	return row
}

func (mc *metricsConn) Exec(ctx context.Context, query string, args ...any) error {
	start := time.Now()
	err := mc.Conn.Exec(ctx, query, args...)
	mc.m.ClickHouseDuration.WithLabelValues("exec").Observe(time.Since(start).Seconds())
	return err
}

func (mc *metricsConn) PrepareBatch(ctx context.Context, query string, opts ...driver.PrepareBatchOption) (driver.Batch, error) {
	start := time.Now()
	b, err := mc.Conn.PrepareBatch(ctx, query, opts...)
	mc.m.ClickHouseDuration.WithLabelValues("prepare_batch").Observe(time.Since(start).Seconds())
	return b, err
}

func (mc *metricsConn) Select(ctx context.Context, dest any, query string, args ...any) error {
	start := time.Now()
	err := mc.Conn.Select(ctx, dest, query, args...)
	mc.m.ClickHouseDuration.WithLabelValues("select").Observe(time.Since(start).Seconds())
	return err
}

// SetMetrics instruments the ClickHouse connection with query duration metrics.
func (c *Client) SetMetrics(m *metrics.Metrics) {
	if m == nil || c == nil || c.Conn == nil {
		return
	}
	if _, ok := c.Conn.(*metricsConn); ok {
		return
	}
	c.Conn = &metricsConn{Conn: c.Conn, m: m}
}

// NewClient creates a new ClickHouse client from config.
func NewClient(cfg *config.Config) (*Client, error) {
	tlsConfig, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}

	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{fmt.Sprintf("%s:%d", cfg.ClickHouseHost, cfg.ClickHousePort)},
		Auth: clickhouse.Auth{
			Database: cfg.ClickHouseDatabase,
			Username: cfg.ClickHouseUser,
			Password: cfg.ClickHousePassword,
		},
		TLS:      tlsConfig,
		Settings: querySettings(cfg),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to connect to ClickHouse: %w", err)
	}

	if err := conn.Ping(context.Background()); err != nil {
		return nil, fmt.Errorf("failed to ping ClickHouse: %w", err)
	}

	return &Client{Conn: conn}, nil
}

// querySettings turns the configured per-query limits (#344-I) into session
// settings sent with every query. Unset (0) limits are omitted rather than
// sent as 0, so the server or user profile keeps deciding for them.
func querySettings(cfg *config.Config) clickhouse.Settings {
	settings := clickhouse.Settings{}
	if cfg.ClickHouseMaxExecutionTime > 0 {
		settings["max_execution_time"] = cfg.ClickHouseMaxExecutionTime
	}
	if cfg.ClickHouseMaxMemoryUsage > 0 {
		settings["max_memory_usage"] = cfg.ClickHouseMaxMemoryUsage
		// Spill GROUP BY / ORDER BY to disk at half the cap instead of failing:
		// package-wide aggregations over a large corpus otherwise abort
		// mid-stream and a page renders empty.
		settings["max_bytes_before_external_group_by"] = cfg.ClickHouseMaxMemoryUsage / 2
		settings["max_bytes_before_external_sort"] = cfg.ClickHouseMaxMemoryUsage / 2
	}
	if cfg.ClickHouseMaxThreads > 0 {
		settings["max_threads"] = cfg.ClickHouseMaxThreads
	}
	if len(settings) == 0 {
		return nil
	}
	return settings
}

// Close closes the ClickHouse connection.
func (c *Client) Close() error {
	return c.Conn.Close()
}

// HashExists reports whether the queue has a non-failed job for this content
// hash, judged on the job's latest status (see latestJobs). A failed job does
// not count, so its file is picked up again.
func (c *Client) HashExists(ctx context.Context, hash string) (bool, error) {
	var count uint64
	err := c.Conn.QueryRow(ctx,
		"SELECT count() FROM ("+latestJobs("WHERE job_id IN (SELECT job_id FROM ingestion_queue WHERE sha256_hash = ?)")+") WHERE latest_status != 'failed'", hash).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("failed to check hash existence: %w", err)
	}
	return count > 0, nil
}

// VEXTargetHashExists checks the latest queue state for the same VEX bytes
// and explicit target; another copy of the SBOM needs its own statements.
func (c *Client) VEXTargetHashExists(ctx context.Context, hash, sbomID string) (bool, error) {
	var count uint64
	err := c.Conn.QueryRow(ctx,
		"SELECT count() FROM ("+latestJobs("WHERE job_id IN (SELECT job_id FROM ingestion_queue WHERE sha256_hash = ?)")+") WHERE latest_status != 'failed' AND job_type = ? AND target_sbom_id = ?",
		hash, models.JobTypeVEX, sbomID).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("failed to check VEX target hash existence: %w", err)
	}
	return count > 0, nil
}

// SBOMExists checks if an SBOM with the given ID already exists.
func (c *Client) SBOMExists(ctx context.Context, sbomID interface{}) (bool, error) {
	var count uint64
	err := c.Conn.QueryRow(ctx,
		"SELECT count() FROM sboms FINAL WHERE sbom_id = ?", sbomID).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("failed to check sbom existence: %w", err)
	}
	return count > 0, nil
}

// VEXDocumentExists checks if a VEX document has already been ingested.
func (c *Client) VEXDocumentExists(ctx context.Context, documentID string) (bool, error) {
	var count uint64
	err := c.Conn.QueryRow(ctx,
		"SELECT count() FROM vex_statements FINAL WHERE document_id = ? LIMIT 1", documentID).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("failed to check vex document existence: %w", err)
	}
	return count > 0, nil
}

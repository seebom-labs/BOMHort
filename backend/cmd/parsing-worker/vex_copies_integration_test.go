package main

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestVEXExplicitCopiesAndRetrySeeded(t *testing.T) {
	if os.Getenv("CLICKHOUSE_HOST") == "" {
		t.Skip("CLICKHOUSE_HOST not set")
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	c, err := clickhouse.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx := context.Background()
	docID := "https://example.com/vex/" + uuid.NewString()
	a, b := uuid.NewString(), uuid.NewString()
	t.Cleanup(func() {
		if err := c.DeleteVEXDocument(ctx, docID); err != nil {
			t.Error(err)
		}
	})
	doc := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"` + docID + `","timestamp":"2026-12-01T00:00:00Z","statements":[{"vulnerability":{"name":"CVE-2024-0001"},"products":[{"@id":"https://example.com/app"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`
	open := func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(doc)), nil }
	for _, target := range []string{a} {
		job := models.IngestionJob{SourceFile: "app.openvex.json", TargetSBOMID: target}
		if err := processVEXJob(ctx, cfg, c, open, job); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.CloneUploadedScopedVEX(ctx, uuid.MustParse(a), uuid.MustParse(b), "", "", ""); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{b, b} {
		job := models.IngestionJob{SourceFile: "app.openvex.json", TargetSBOMID: target}
		if err := processVEXJob(ctx, cfg, c, open, job); err != nil {
			t.Fatal(err)
		}
	}
	var count, targets uint64
	if err := c.Conn.QueryRow(ctx, "SELECT count(), uniqExact(sbom_id) FROM vex_statements FINAL WHERE document_id = ?", docID).Scan(&count, &targets); err != nil {
		t.Fatal(err)
	}
	if count != 2 || targets != 2 {
		t.Fatalf("explicit VEX copies after retry = %d rows/%d targets, want 2/2", count, targets)
	}
	hash := strings.Repeat("f", 64)
	job := models.IngestionJob{JobID: uuid.New(), CreatedAt: time.Now(), JobType: models.JobTypeVEX, SHA256Hash: hash, TargetSBOMID: a}
	t.Cleanup(func() {
		if err := c.Conn.Exec(ctx, "ALTER TABLE ingestion_queue DELETE WHERE job_id = ? SETTINGS mutations_sync = 1", job.JobID); err != nil {
			t.Error(err)
		}
	})
	if err := c.EnqueueJobs(ctx, []models.IngestionJob{job}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{a, b} {
		exists, err := c.VEXTargetHashExists(ctx, hash, target)
		if err != nil || exists != (target == a) {
			t.Fatalf("VEX target %s: exists=%v, err=%v", target, exists, err)
		}
	}
}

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
	for _, shape := range []struct {
		name, documentTime, statementTime, actionTime string
	}{
		{"seconds", `"timestamp":"2026-12-01T00:00:00Z",`, "", ""},
		{"nanoseconds-offset", `"timestamp":"2026-12-01T02:00:00.123456789+02:00",`, "", ""},
		{"statement-milliseconds", "", `"timestamp":"2026-12-01T00:00:00.123Z",`, ""},
		{"action-half-second", `"timestamp":"2026-12-01T00:00:00Z",`, "", `"action_statement_timestamp":"2026-12-01T00:00:00.5Z",`},
		{"missing", "", "", ""},
	} {
		t.Run(shape.name, func(t *testing.T) {
			docID := "https://example.com/vex/" + uuid.NewString()
			a, b := uuid.NewString(), uuid.NewString()
			t.Cleanup(func() {
				if err := c.DeleteVEXDocument(ctx, docID); err != nil {
					t.Error(err)
				}
			})
			doc := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"` + docID + `",` + shape.documentTime + `"statements":[{` + shape.statementTime + shape.actionTime + `"vulnerability":{"name":"CVE-2024-0001"},"products":[{"@id":"https://example.com/app"}],"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}`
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
			if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{{
				DiscoveredAt: time.Now(), SBOMID: uuid.MustParse(b),
				PURL: "pkg:generic/app@1", VulnID: "CVE-2024-0001",
			}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := c.Conn.Exec(ctx, "ALTER TABLE vulnerabilities DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", b); err != nil {
					t.Error(err)
				}
			})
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
			// Keep the persisted statement but simulate a crash before evidence application.
			jobB := models.IngestionJob{SourceFile: "app.openvex.json", TargetSBOMID: b}
			if err := processVEXJob(ctx, cfg, c, open, jobB); err != nil {
				t.Fatal(err)
			}
			if err := c.Conn.Exec(ctx, "ALTER TABLE vulnerabilities UPDATE reachability = 'unknown' WHERE sbom_id = ? SETTINGS mutations_sync = 1", b); err != nil {
				t.Fatal(err)
			}
			if err := processVEXJob(ctx, cfg, c, open, jobB); err != nil {
				t.Fatal(err)
			}
			var reachability string
			if err := c.Conn.QueryRow(ctx, "SELECT reachability FROM vulnerabilities FINAL WHERE sbom_id = ?", b).Scan(&reachability); err != nil {
				t.Fatal(err)
			}
			if reachability != models.ReachabilityNotReachable {
				t.Fatalf("retry did not repair reachability: %q", reachability)
			}
			doc = strings.Replace(doc, `"status":"not_affected"`, `"status":"affected"`, 1)
			doc = strings.Replace(doc, `"justification":"vulnerable_code_not_in_execute_path"`, `"impact_statement":"reachability: reachable"`, 1)
			for _, target := range []string{a, b} {
				if err := processVEXJob(ctx, cfg, c, open, models.IngestionJob{SourceFile: "app.openvex.json", TargetSBOMID: target}); err != nil {
					t.Fatal(err)
				}
			}
			var affected uint64
			if err := c.Conn.QueryRow(ctx, "SELECT count(), countIf(status = 'affected') FROM vex_statements FINAL WHERE document_id = ?", docID).Scan(&count, &affected); err != nil {
				t.Fatal(err)
			}
			if count != 2 || affected != 0 {
				t.Fatalf("same-ID update = %d rows/%d affected, want 2/0", count, affected)
			}
			if err := c.Conn.QueryRow(ctx, "SELECT reachability FROM vulnerabilities FINAL WHERE sbom_id = ?", b).Scan(&reachability); err != nil {
				t.Fatal(err)
			}
			if reachability != models.ReachabilityNotReachable {
				t.Fatal("ignored update changed reachability")
			}
			newDocID := docID + "/new"
			doc = strings.Replace(doc, docID, newDocID, 1)
			t.Cleanup(func() {
				if err := c.DeleteVEXDocument(ctx, newDocID); err != nil {
					t.Error(err)
				}
			})
			for _, target := range []string{a, b} {
				if err := processVEXJob(ctx, cfg, c, open, models.IngestionJob{SourceFile: "app.openvex.json", TargetSBOMID: target}); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.Conn.QueryRow(ctx, "SELECT countIf(status = 'affected') FROM vex_statements FINAL WHERE document_id = ?", newDocID).Scan(&affected); err != nil {
				t.Fatal(err)
			}
			if affected != 2 {
				t.Fatalf("new document ID = %d affected, want 2", affected)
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
		})
	}
}

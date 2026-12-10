package clickhouse

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCryptoRepairRejectsConflictingSnapshotVersionsIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	id := uuid.New()
	t.Cleanup(func() {
		for _, table := range []string{"sbom_packages", "license_compliance"} {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err := c.Conn.Exec(cleanupCtx, "ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", id)
			cancel()
			if err != nil {
				t.Errorf("remove conflict fixture from %s: %v", table, err)
			}
		}
	})
	for _, table := range []string{"sbom_packages", "license_compliance"} {
		if err := c.Conn.Exec(ctx, "SYSTEM STOP MERGES "+table); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := c.Conn.Exec(cleanupCtx, "SYSTEM START MERGES "+table); err != nil {
				t.Errorf("restart merges for %s: %v", table, err)
			}
		})
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := c.Conn.Exec(ctx, `INSERT INTO sbom_packages (sbom_id, ingested_at, package_names) SETTINGS optimize_on_insert = 0
		VALUES (?, ?, ?), (?, ?, ?)`, id, now, []string{"a"}, id, now, []string{"b"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CryptoBackfillPackages(ctx, id); err == nil || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("ambiguous package rows accepted: %v", err)
	}
	if err := c.Conn.Exec(ctx, `INSERT INTO license_compliance
		(sbom_id, checked_at, license_id, category, package_count, non_compliant_packages) SETTINGS optimize_on_insert = 0
		VALUES (?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?)`,
		id, now, "MIT", "permissive", uint32(1), []string{},
		id, now, "MIT", "unapproved", uint32(1), []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CryptoBackfillLicenses(ctx, id); err == nil || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("ambiguous license decisions accepted: %v", err)
	}
}

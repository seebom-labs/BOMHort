package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestLicenseComplianceAffectedSBOMsSeeded verifies that QueryLicenseCompliance
// keeps each SBOM ID paired with its own document name even when multiple SBOMs
// share the same document_name.
//
// Writes to sboms and license_compliance, so run it only against a disposable
// database. Skipped unless CLICKHOUSE_HOST is set.
func TestLicenseComplianceAffectedSBOMsSeeded(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sbomA := uuid.New()
	sbomB := uuid.New()
	sbomC := uuid.New()
	licID := "MIT-it-" + sbomA.String()[:8]

	seeds := []struct {
		id   uuid.UUID
		name string
	}{
		{sbomA, "payment-api"},
		{sbomB, "payment-api"},
		{sbomC, "gateway"},
	}

	t.Cleanup(func() {
		for _, s := range seeds {
			for _, table := range []string{"sboms", "license_compliance"} {
				_ = c.Conn.Exec(context.Background(),
					"ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", s.id)
			}
		}
	})

	now := time.Now()
	var complianceRows []models.LicenseCompliance
	for _, s := range seeds {
		source := "integration-test/" + s.id.String() + ".spdx.json"
		if err := c.InsertSBOM(ctx, &models.SBOM{
			IngestedAt:   now,
			SBOMID:       s.id,
			SourceFile:   source,
			SPDXVersion:  "SPDX-2.3",
			DocumentName: s.name,
			SHA256Hash:   uuid.NewString(),
			CreationDate: now,
		}); err != nil {
			t.Fatalf("InsertSBOM(%s): %v", s.id, err)
		}
		complianceRows = append(complianceRows, models.LicenseCompliance{
			CheckedAt:            now,
			SBOMID:               s.id,
			SourceFile:           source,
			LicenseID:            licID,
			Category:             "permissive",
			PackageCount:         1,
			NonCompliantPackages: []string{},
			ExemptedPackages:     []string{},
		})
	}
	if err := c.InsertLicenseCompliance(ctx, complianceRows); err != nil {
		t.Fatalf("InsertLicenseCompliance: %v", err)
	}

	items, err := c.QueryLicenseCompliance(ctx, licID)
	if err != nil {
		t.Fatalf("QueryLicenseCompliance: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("len(items) = %d, want 1", len(items))
	}
	if items[0].SBOMCount != 3 {
		t.Fatalf("SBOMCount = %d, want 3", items[0].SBOMCount)
	}
	if len(items[0].AffectedSBOMs) != 3 {
		t.Fatalf("len(AffectedSBOMs) = %d, want 3 (%+v)", len(items[0].AffectedSBOMs), items[0].AffectedSBOMs)
	}

	got := make(map[string]string, len(items[0].AffectedSBOMs))
	for _, a := range items[0].AffectedSBOMs {
		got[a.SBOMID] = a.DocumentName
	}
	for _, s := range seeds {
		if got[s.id.String()] != s.name {
			t.Errorf("AffectedSBOMs[%s] = %q, want %q", s.id, got[s.id.String()], s.name)
		}
	}
}


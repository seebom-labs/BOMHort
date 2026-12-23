package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestProjectExistsSeeded(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	project := "sarif-exists-" + uuid.NewString()
	exists, err := c.ProjectExists(ctx, project)
	if err != nil {
		t.Fatalf("ProjectExists(missing): %v", err)
	}
	if exists {
		t.Fatalf("ProjectExists(%q) = true before insert, want false", project)
	}

	sbomID := uuid.New()
	t.Cleanup(func() {
		_ = c.Conn.Exec(context.Background(),
			"ALTER TABLE sboms DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", sbomID)
	})
	now := time.Now().UTC().Truncate(time.Second)
	if err := c.InsertSBOM(ctx, &models.SBOM{
		IngestedAt:   now,
		SBOMID:       sbomID,
		SourceFile:   "pushed/" + uuid.NewString() + "-sbom.cdx.json",
		SPDXVersion:  "CycloneDX-1.5",
		DocumentName: project + " - service",
		SHA256Hash:   uuid.NewString(),
		CreationDate: now,
	}); err != nil {
		t.Fatalf("InsertSBOM: %v", err)
	}

	exists, err = c.ProjectExists(ctx, project)
	if err != nil {
		t.Fatalf("ProjectExists(present): %v", err)
	}
	if !exists {
		t.Fatalf("ProjectExists(%q) = false after insert via document_name fallback, want true", project)
	}
}

func TestProjectVulnerabilitiesVEXSuppressedSBOMsSeeded(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	project := "sarif-vex-" + uuid.NewString()
	sbom1 := uuid.New()
	sbom2 := uuid.New()
	t.Cleanup(func() {
		for _, table := range []string{"sboms", "vulnerabilities", "vex_statements"} {
			_ = c.Conn.Exec(context.Background(),
				"ALTER TABLE "+table+" DELETE WHERE sbom_id IN (?, ?) SETTINGS mutations_sync = 1", sbom1, sbom2)
		}
	})

	t0 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	t1 := t0.Add(30 * time.Minute)
	t2 := t0.Add(time.Hour)
	for _, spec := range []struct {
		id  uuid.UUID
		at  time.Time
		src string
	}{
		{sbom1, t0, "pushed/" + uuid.NewString() + "-v1.cdx.json"},
		{sbom2, t1, "pushed/" + uuid.NewString() + "-v2.cdx.json"},
	} {
		if err := c.InsertSBOM(ctx, &models.SBOM{
			IngestedAt:   spec.at,
			SBOMID:       spec.id,
			SourceFile:   spec.src,
			SPDXVersion:  "CycloneDX-1.5",
			DocumentName: project,
			Project:      project,
			SHA256Hash:   uuid.NewString(),
			CreationDate: spec.at,
		}); err != nil {
			t.Fatalf("InsertSBOM: %v", err)
		}
	}

	purl := "pkg:golang/example.com/sarif-mod@v1.0.0"
	for _, id := range []uuid.UUID{sbom1, sbom2} {
		if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{
			{
				DiscoveredAt: t0,
				SBOMID:       id,
				Project:      project,
				VulnID:       "CVE-2026-50001",
				Severity:     "HIGH",
				CVSSScore:    7.5,
				PURL:         purl,
				Summary:      "partially suppressed across SBOMs",
			},
			{
				DiscoveredAt: t0,
				SBOMID:       id,
				Project:      project,
				VulnID:       "CVE-2026-50002",
				Severity:     "CRITICAL",
				CVSSScore:    9.8,
				PURL:         purl,
				Summary:      "superseded not_affected on second SBOM",
			},
			{
				DiscoveredAt: t0,
				SBOMID:       id,
				Project:      project,
				VulnID:       "CVE-2026-50003",
				Severity:     "MEDIUM",
				CVSSScore:    5.3,
				PURL:         purl,
				Summary:      "suppressed in all SBOMs",
			},
		}); err != nil {
			t.Fatalf("InsertVulnerabilities: %v", err)
		}
	}

	if err := c.InsertVEXStatements(ctx, []models.VEXStatement{
		// CVE-2026-50001: only sbom1 is not_affected; sbom2 has no VEX.
		{
			VEXID:         uuid.New(),
			SBOMID:        sbom1.String(),
			Project:       project,
			VulnID:        "CVE-2026-50001",
			ProductPURL:   purl,
			Status:        "not_affected",
			Justification: "vulnerable_code_not_in_execute_path",
			VEXTimestamp:  t1,
			IngestedAt:    t1,
		},
		// CVE-2026-50002: sbom1 is not_affected; sbom2 had not_affected then affected.
		{
			VEXID:         uuid.New(),
			SBOMID:        sbom1.String(),
			Project:       project,
			VulnID:        "CVE-2026-50002",
			ProductPURL:   purl,
			Status:        "not_affected",
			Justification: "component_not_present",
			VEXTimestamp:  t1,
			IngestedAt:    t1,
		},
		{
			VEXID:         uuid.New(),
			SBOMID:        sbom2.String(),
			Project:       project,
			VulnID:        "CVE-2026-50002",
			ProductPURL:   purl,
			Status:        "not_affected",
			Justification: "component_not_present",
			VEXTimestamp:  t0,
			IngestedAt:    t0,
		},
		{
			VEXID:        uuid.New(),
			SBOMID:       sbom2.String(),
			Project:      project,
			VulnID:       "CVE-2026-50002",
			ProductPURL:  purl,
			Status:       "affected",
			VEXTimestamp: t2,
			IngestedAt:   t2,
		},
		// CVE-2026-50003: sbom1 is not_affected, sbom2 is fixed.
		{
			VEXID:         uuid.New(),
			SBOMID:        sbom1.String(),
			Project:       project,
			VulnID:        "CVE-2026-50003",
			ProductPURL:   purl,
			Status:        "not_affected",
			Justification: "vulnerable_code_not_present",
			VEXTimestamp:  t1,
			IngestedAt:    t1,
		},
		{
			VEXID:        uuid.New(),
			SBOMID:       sbom2.String(),
			Project:      project,
			VulnID:       "CVE-2026-50003",
			ProductPURL:  purl,
			Status:       "fixed",
			VEXTimestamp: t1,
			IngestedAt:   t1,
		},
	}); err != nil {
		t.Fatalf("InsertVEXStatements: %v", err)
	}

	items, err := c.QueryProjectVulnerabilities(ctx, project, "")
	if err != nil {
		t.Fatalf("QueryProjectVulnerabilities: %v", err)
	}
	byID := make(map[string]int, len(items))
	for i := range items {
		byID[items[i].VulnID] = i
	}

	check := func(vulnID string, wantAffected, wantSuppressed uint64) {
		t.Helper()
		idx, ok := byID[vulnID]
		if !ok {
			t.Fatalf("%s missing from QueryProjectVulnerabilities", vulnID)
		}
		got := items[idx]
		if got.AffectedSBOMs != wantAffected || got.VEXSuppressedSBOMs != wantSuppressed {
			t.Fatalf("%s: got affected=%d suppressed=%d (vex_status=%q), want affected=%d suppressed=%d",
				vulnID, got.AffectedSBOMs, got.VEXSuppressedSBOMs, got.VEXStatus, wantAffected, wantSuppressed)
		}
	}

	check("CVE-2026-50001", 2, 1)
	check("CVE-2026-50002", 2, 1)
	check("CVE-2026-50003", 2, 2)
}

func TestStreamVulnerabilitiesCarriesVEXJustificationSeeded(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	project := "sarif-stream-" + uuid.NewString()
	sbomID := uuid.New()
	t.Cleanup(func() {
		for _, table := range []string{"sboms", "vulnerabilities", "vex_statements"} {
			_ = c.Conn.Exec(context.Background(),
				"ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", sbomID)
		}
	})

	now := time.Now().UTC().Truncate(time.Second)
	purl := "pkg:golang/example.com/stream@v1.0.0"
	if err := c.InsertSBOM(ctx, &models.SBOM{
		IngestedAt:   now,
		SBOMID:       sbomID,
		SourceFile:   "services/api/bom.cdx.json",
		SPDXVersion:  "CycloneDX-1.5",
		DocumentName: project,
		Project:      project,
		SHA256Hash:   uuid.NewString(),
		CreationDate: now,
	}); err != nil {
		t.Fatalf("InsertSBOM: %v", err)
	}
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{{
		DiscoveredAt: now,
		SBOMID:       sbomID,
		Project:      project,
		VulnID:       "CVE-2026-50004",
		Severity:     "HIGH",
		CVSSScore:    8.1,
		PURL:         purl,
		Summary:      "stream justification check",
	}}); err != nil {
		t.Fatalf("InsertVulnerabilities: %v", err)
	}
	if err := c.InsertVEXStatements(ctx, []models.VEXStatement{{
		VEXID:         uuid.New(),
		SBOMID:        sbomID.String(),
		Project:       project,
		VulnID:        "CVE-2026-50004",
		ProductPURL:   purl,
		Status:        "not_affected",
		Justification: "vulnerable_code_not_in_execute_path",
		VEXTimestamp:  now,
		IngestedAt:    now,
	}}); err != nil {
		t.Fatalf("InsertVEXStatements: %v", err)
	}

	cur, err := c.StreamVulnerabilities(ctx, "", VulnFilter{Projects: []string{project}})
	if err != nil {
		t.Fatalf("StreamVulnerabilities: %v", err)
	}
	defer cur.Close()

	if !cur.Next() {
		t.Fatalf("expected 1 streamed row, got none (err=%v)", cur.Err())
	}
	item := cur.Item()
	if cur.Err() != nil {
		t.Fatalf("cursor error: %v", cur.Err())
	}
	if item.VEXStatus != "not_affected" || item.VEXJustification != "vulnerable_code_not_in_execute_path" {
		t.Fatalf("got status=%q justification=%q, want not_affected / vulnerable_code_not_in_execute_path",
			item.VEXStatus, item.VEXJustification)
	}
}

package main

import (
	"testing"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/notify"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestBuildSBOMNotificationEvents(t *testing.T) {
	sbomID := uuid.New()
	s := models.SBOM{
		SBOMID:       sbomID,
		DocumentName: "checkout-v1",
		Project:      "checkout",
		Cluster:      "prod-eu",
		Origin:       "ci",
	}
	vulns := []models.Vulnerability{
		{SBOMID: sbomID, VulnID: "CVE-2026-1", Severity: "CRITICAL", PURL: "pkg:golang/a@1", Project: "checkout", Cluster: "prod-eu"},
		{SBOMID: sbomID, VulnID: "CVE-2026-2", Severity: "HIGH", PURL: "pkg:golang/b@1", AdvisoryStatus: advisory.StatusNotAffected},
	}
	lics := []models.LicenseCompliance{
		{SBOMID: sbomID, LicenseID: "MIT", Category: "permissive", NonCompliantPackages: []string{}},
		{SBOMID: sbomID, LicenseID: "AGPL-3.0-only", Category: "copyleft", NonCompliantPackages: []string{"bad-pkg"}, Project: "checkout", Cluster: "prod-eu"},
	}

	events := buildSBOMNotificationEvents(s, 10, vulns, lics)
	// Expected: 1 sbom.ingested + 1 finding.new (not_affected skipped) + 1 policy.violation (compliant skipped)
	if len(events) != 3 {
		t.Fatalf("got %d events, want 3: %+v", len(events), events)
	}
	if events[0].Type != notify.EventSBOMIngested || events[0].SBOM.PackageCount != 10 || events[0].SBOM.VulnCount != 2 {
		t.Errorf("events[0] = %+v", events[0])
	}
	if events[1].Type != notify.EventFindingNew || events[1].Finding.VulnID != "CVE-2026-1" || events[1].Origin != "ci" {
		t.Errorf("events[1] = %+v", events[1])
	}
	if events[2].Type != notify.EventPolicyViolation || events[2].Policy.LicenseID != "AGPL-3.0-only" || events[2].Policy.NonCompliantCount != 1 {
		t.Errorf("events[2] = %+v", events[2])
	}
}

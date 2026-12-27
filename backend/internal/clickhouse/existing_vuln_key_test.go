package clickhouse

import (
	"testing"

	"github.com/google/uuid"
)

func TestExistingVulnKey(t *testing.T) {
	sbomA := uuid.New()
	sbomB := uuid.New()
	const (
		vulnID = "GHSA-9370-shared-0001"
		purl   = "pkg:golang/example.com/shared@v1.0.0"
	)

	keyA1 := ExistingVulnKey(sbomA, vulnID, purl)
	keyA2 := ExistingVulnKey(sbomA, vulnID, purl)
	keyB := ExistingVulnKey(sbomB, vulnID, purl)

	if keyA1 != keyA2 {
		t.Fatalf("same (sbom_id, vuln_id, purl) produced different keys: %q vs %q", keyA1, keyA2)
	}
	if keyA1 == keyB {
		t.Fatalf("different SBOM IDs produced identical key: %q", keyA1)
	}
	if keyA1 == ExistingVulnKey(sbomA, "GHSA-other", purl) {
		t.Fatalf("different vuln IDs produced identical key: %q", keyA1)
	}
	if keyA1 == ExistingVulnKey(sbomA, vulnID, "pkg:golang/example.com/other@v1.0.0") {
		t.Fatalf("different PURLs produced identical key: %q", keyA1)
	}
}

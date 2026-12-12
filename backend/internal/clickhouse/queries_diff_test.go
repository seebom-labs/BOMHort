package clickhouse

import (
	"testing"
)

func TestComputeSBOMDiffAndDivergence(t *testing.T) {
	ga := &sbomPackageGraph{
		names:    []string{"app", "curl", "openssl", "old-only"},
		versions: []string{"1.0", "8.0", "3.0.1", "0.1"},
		purls:    []string{"pkg:generic/app@1.0", "pkg:generic/curl@8.0", "pkg:generic/openssl@3.0.1", "pkg:generic/old-only@0.1"},
	}
	gb := &sbomPackageGraph{
		names:      []string{"app", "curl", "openssl", "new-only"},
		versions:   []string{"1.0", "8.0", "3.0.2", "1.2"},
		purls:      []string{"pkg:generic/app@1.0", "pkg:generic/curl@8.0", "pkg:generic/openssl@3.0.2", "pkg:generic/new-only@1.2"},
		relSources: []uint32{0, 0, 1, 0},
		relTargets: []uint32{0, 1, 2, 3},
		relTypes:   []string{"DESCRIBES", "DEPENDS_ON", "DEPENDS_ON", "DEPENDS_ON"},
	}

	diff := computeSBOMDiff("a", "b", ga, gb)
	if diff.UnchangedCount != 2 {
		t.Errorf("UnchangedCount = %d, want 2", diff.UnchangedCount)
	}
	if len(diff.Added) != 1 || diff.Added[0].Name != "new-only" {
		t.Errorf("Added = %+v", diff.Added)
	}
	if len(diff.Removed) != 1 || diff.Removed[0].Name != "old-only" {
		t.Errorf("Removed = %+v", diff.Removed)
	}
	if len(diff.Changed) != 1 || diff.Changed[0].Name != "openssl" || diff.Changed[0].OldVersion != "3.0.1" || diff.Changed[0].NewVersion != "3.0.2" {
		t.Errorf("Changed = %+v", diff.Changed)
	}
	if len(diff.Divergence) != 2 || diff.Divergence[0].Name != "curl" || diff.Divergence[0].Depth != 1 {
		t.Errorf("Divergence = %+v, want curl at depth 1 first", diff.Divergence)
	}

	vdiff := computeVulnDiff(
		map[string]string{"CVE-2024-1": "pkg:generic/openssl@3.0.1", "CVE-2024-2": "pkg:generic/old-only@0.1"},
		map[string]string{"CVE-2024-3": "pkg:generic/new-only@1.2"},
		diff.Changed,
	)
	if len(vdiff.Fixed) != 1 || vdiff.Fixed[0] != "CVE-2024-1" {
		t.Errorf("Fixed = %v, want [CVE-2024-1]", vdiff.Fixed)
	}
	if len(vdiff.Added) != 1 || vdiff.Added[0] != "CVE-2024-3" {
		t.Errorf("Added = %v, want [CVE-2024-3]", vdiff.Added)
	}
}

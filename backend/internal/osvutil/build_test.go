package osvutil

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

func TestBuildVulnerability(t *testing.T) {
	id := uuid.New()
	entry := osv.VulnEntry{
		ID:      "GHSA-xxxx-yyyy-zzzz",
		Summary: "bad thing",
		Aliases: []string{"CVE-2024-1"},
		Severity: []osv.Severity{
			{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		},
		DatabaseSpecific: map[string]interface{}{
			"cwe_ids":  []interface{}{"CWE-79"},
			"severity": "HIGH",
		},
	}
	v := BuildVulnerability(entry, id, "a.json", "pkg:golang/x@1", 3)

	if v.SBOMID != id || v.PURL != "pkg:golang/x@1" || v.SourceFile != "a.json" || v.DependencyDepth != 3 {
		t.Fatalf("identity fields not carried over: %+v", v)
	}
	if v.VulnID != entry.ID || v.Summary != entry.Summary || len(v.Aliases) != 1 {
		t.Fatalf("OSV fields not carried over: %+v", v)
	}
	if v.Severity != ClassifySeverity(entry) || v.OSVJSON == "" {
		t.Fatalf("derived fields missing: %+v", v)
	}
	if v.CVSSScore != float32(9.8) || v.CVSSVersion != "3.1" || v.CVSSVector == "" {
		t.Fatalf("cvss fields not carried over: score=%v version=%q vector=%q", v.CVSSScore, v.CVSSVersion, v.CVSSVector)
	}
	// CWE ids survive into the row (#409), not just into the raw osv_json blob.
	if len(v.CWEIDs) != 1 || v.CWEIDs[0] != "CWE-79" {
		t.Fatalf("cwe_ids not carried over: %+v", v.CWEIDs)
	}
	if v.FindingKind != "vulnerability" {
		t.Fatalf("expected finding_kind 'vulnerability', got %q", v.FindingKind)
	}

	malEntry := osv.VulnEntry{
		ID:      "MAL-2024-1234",
		Summary: "Malicious package backdoor",
	}
	malV := BuildVulnerability(malEntry, id, "b.json", "pkg:npm/evil@1.0.0", 1)
	if malV.FindingKind != "malicious" {
		t.Fatalf("expected finding_kind 'malicious', got %q", malV.FindingKind)
	}
	if malV.Severity != "CRITICAL" {
		t.Fatalf("expected severity 'CRITICAL' for MAL- entry, got %q", malV.Severity)
	}
}

// osv.dev's distribution records name their CVE under upstream only (#882).
func TestAliases(t *testing.T) {
	cases := []struct {
		name  string
		entry osv.VulnEntry
		want  []string
	}{
		{"no upstream keeps aliases", osv.VulnEntry{ID: "GHSA-1", Aliases: []string{"CVE-2024-1"}}, []string{"CVE-2024-1"}},
		{"debian record", osv.VulnEntry{ID: "DEBIAN-CVE-2023-4911", Upstream: []string{"CVE-2023-4911"}}, []string{"CVE-2023-4911"}},
		{"dsa names the debian record too", osv.VulnEntry{ID: "DSA-5514-1", Upstream: []string{"CVE-2023-4911", "DEBIAN-CVE-2023-4911"}},
			[]string{"CVE-2023-4911", "DEBIAN-CVE-2023-4911"}},
		{"aliases first, duplicates and own id dropped", osv.VulnEntry{ID: "UBUNTU-CVE-2023-4911",
			Aliases: []string{"CVE-2023-4911"}, Upstream: []string{"cve-2023-4911", " ", "ubuntu-cve-2023-4911", "USN-6409-1"}},
			[]string{"CVE-2023-4911", "USN-6409-1"}},
		{"a bundle of several CVEs adds nothing", osv.VulnEntry{ID: "RHSA-2023:5455", Aliases: []string{"X-1"},
			Upstream: []string{"CVE-2023-4527", "CVE-2023-4806", "CVE-2023-4813", "CVE-2023-4911"}}, []string{"X-1"}},
		{"upstream without a CVE adds nothing", osv.VulnEntry{ID: "DLA-1-1", Upstream: []string{"DEBIAN-X-1"}}, nil},
		{"a second CVE named only by a distribution id is a bundle", osv.VulnEntry{ID: "USN-6409-1",
			Upstream: []string{"CVE-2023-4911", "UBUNTU-CVE-2023-4527", "UBUNTU-CVE-2023-4911"}}, nil},
		{"one CVE named by several ids is not a bundle", osv.VulnEntry{ID: "USN-1-1",
			Upstream: []string{"CVE-2023-4911", "UBUNTU-CVE-2023-4911"}}, []string{"CVE-2023-4911", "UBUNTU-CVE-2023-4911"}},
		{"distribution-only upstream still exposes its CVE", osv.VulnEntry{ID: "USN-1-1",
			Upstream: []string{"UBUNTU-CVE-2023-4911"}}, []string{"UBUNTU-CVE-2023-4911", "CVE-2023-4911"}},
		{"lowercase upstream exposes canonical CVE", osv.VulnEntry{ID: "USN-1-1",
			Upstream: []string{"cve-2023-4911"}}, []string{"CVE-2023-4911"}},
	}
	for _, c := range cases {
		if got := Aliases(c.entry); !slices.Equal(got, c.want) {
			t.Errorf("%s: Aliases = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestBuildVulnerability_DistributionRecordGetsItsCVE(t *testing.T) {
	entry := osv.VulnEntry{ID: "DEBIAN-CVE-2023-4911", Upstream: []string{"CVE-2023-4911"}}
	v := BuildVulnerability(entry, uuid.New(), "debian.cdx.json", "pkg:deb/debian/libc6@2.36-9+deb12u1?distro=debian-12", 1)
	if !slices.Equal(v.Aliases, []string{"CVE-2023-4911"}) || CVEID(v.VulnID, v.Aliases) != "CVE-2023-4911" {
		t.Fatalf("aliases = %v, cve_id = %q; want CVE-2023-4911", v.Aliases, CVEID(v.VulnID, v.Aliases))
	}
	if !strings.Contains(v.OSVJSON, `"upstream":["CVE-2023-4911"]`) {
		t.Fatalf("osv_json lost upstream: %s", v.OSVJSON)
	}
}

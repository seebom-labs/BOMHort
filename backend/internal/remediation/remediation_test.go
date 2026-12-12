package remediation

import (
	"math"
	"testing"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/internal/purl"
)

func osvFinding(purlString, version, vulnID, severity, record string) Finding {
	return Finding{
		PURL: purlString, Version: version, VulnID: vulnID, Severity: severity,
		OSVJSON: []byte(record),
	}
}

const goStdlibRecord = `{"id":"GO-2024-0001","affected":[{"package":{"name":"stdlib","ecosystem":"Go"},
"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.21.5"},{"introduced":"1.22.0"},{"fixed":"1.22.3"}]}]}]}`

// A multi-line range: the fix depends on which release line the installed
// version is on.
func TestCandidateFixGoStdlibMultiLine(t *testing.T) {
	cases := map[string]string{
		"1.21.3": "1.21.5",
		"1.22.1": "1.22.3",
	}
	for version, want := range cases {
		got, estimated, ok := CandidateFix(osvFinding("pkg:golang/stdlib@"+version, version, "GO-2024-0001", "HIGH", goStdlibRecord))
		if !ok || estimated || got != want {
			t.Errorf("CandidateFix(%s) = %q estimated=%v ok=%v, want %q", version, got, estimated, ok, want)
		}
	}
	// 1.22.4 is outside every interval: nothing to plan, and no fallback.
	f := osvFinding("pkg:golang/stdlib@1.22.4", "1.22.4", "GO-2024-0001", "HIGH", goStdlibRecord)
	f.FixedVersion = "9.9.9"
	if got, _, ok := CandidateFix(f); ok {
		t.Errorf("CandidateFix(outside range) = %q, want no candidate", got)
	}
}

const npmRecord = `{"id":"GHSA-test","affected":[{"package":{"name":"lodash","ecosystem":"npm"},
"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`

func TestCandidateFixNpm(t *testing.T) {
	got, estimated, ok := CandidateFix(osvFinding("pkg:npm/lodash@4.17.20", "4.17.20", "GHSA-test", "HIGH", npmRecord))
	if !ok || estimated || got != "4.17.21" {
		t.Fatalf("CandidateFix = %q estimated=%v ok=%v, want 4.17.21", got, estimated, ok)
	}
}

// The affected entry may name the package by PURL instead of name/ecosystem.
func TestCandidateFixMatchesAffectedByPURL(t *testing.T) {
	record := `{"id":"GHSA-purl","affected":[{"package":{"purl":"pkg:golang/example.com/lib"},
"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.0"}]}]}]}`
	got, _, ok := CandidateFix(osvFinding("pkg:golang/example.com/lib@1.1.0", "1.1.0", "GHSA-purl", "HIGH", record))
	if !ok || got != "1.2.0" {
		t.Fatalf("CandidateFix = %q ok=%v, want 1.2.0", got, ok)
	}
}

// Maven ranges are ECOSYSTEM and there is no Maven comparator: the stored
// fixed_version is used, and flagged as estimated.
func TestCandidateFixMavenFallsBackToStoredVersion(t *testing.T) {
	record := `{"id":"GHSA-mvn","affected":[{"package":{"name":"org.example:lib","ecosystem":"Maven"},
"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]}`
	f := osvFinding("pkg:maven/org.example/lib@1.0.0", "1.0.0", "GHSA-mvn", "HIGH", record)
	f.FixedVersion = "1.0.1"
	got, estimated, ok := CandidateFix(f)
	if !ok || !estimated || got != "1.0.1" {
		t.Fatalf("CandidateFix = %q estimated=%v ok=%v, want estimated 1.0.1", got, estimated, ok)
	}
	// Without a stored version there is nothing to plan.
	f.FixedVersion = ""
	if got, _, ok := CandidateFix(f); ok {
		t.Fatalf("CandidateFix without stored version = %q, want none", got)
	}
}

// Distro ranges use the repository's dpkg comparator, including backport
// suffixes.
func TestCandidateFixDebianUsesDpkgOrder(t *testing.T) {
	record := `{"id":"DSA-1","affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},
"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1~deb12u2"}]}]}]}`
	purlString := "pkg:deb/debian/openssl@3.0.11-1~deb12u1?distro=debian-12"
	got, estimated, ok := CandidateFix(osvFinding(purlString, "3.0.11-1~deb12u1", "DSA-1", "HIGH", record))
	if !ok || estimated || got != "3.0.11-1~deb12u2" {
		t.Fatalf("CandidateFix = %q estimated=%v ok=%v, want 3.0.11-1~deb12u2", got, estimated, ok)
	}
}

// A last_affected interval has no fix inside it: jumping to an unknown next
// release would be a guess.
func TestCandidateFixLastAffectedHasNoTarget(t *testing.T) {
	record := `{"id":"X","affected":[{"package":{"name":"lib","ecosystem":"npm"},
"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"last_affected":"1.5.0"}]}]}]}`
	if got, _, ok := CandidateFix(osvFinding("pkg:npm/lib@1.2.0", "1.2.0", "X", "HIGH", record)); ok {
		t.Fatalf("CandidateFix = %q, want none for last_affected", got)
	}
}

// Whatever version is chosen must be outside every affected interval of the
// record, not merely greater than the installed one.
func TestCandidateFixIsOutsideEveryInterval(t *testing.T) {
	record := `{"id":"PROP","affected":[{"package":{"name":"lib","ecosystem":"npm"},
"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"},{"introduced":"3.0.0"},{"fixed":"3.5.0"}]}]}]}`
	var entry osv.VulnEntry
	if err := json.Unmarshal([]byte(record), &entry); err != nil {
		t.Fatal(err)
	}
	ivs := intervals(entry.Affected[0].Ranges[0].Events)
	for _, version := range []string{"0.9.0", "1.0.0", "2.5.0", "3.2.0", "4.0.0"} {
		target, _, ok := CandidateFix(osvFinding("pkg:npm/lib@"+version, version, "PROP", "HIGH", record))
		if !ok {
			continue
		}
		for _, iv := range ivs {
			if contains(iv, target, advisory.CompareSemver) {
				t.Errorf("version %s: chosen target %s is still inside %+v", version, target, iv)
			}
		}
	}
}

const (
	npmLeftPad = `{"id":"CVE-2026-0001","affected":[{"package":{"name":"left-pad","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]}`
	npmOther   = `{"id":"CVE-2026-0002","affected":[{"package":{"name":"other","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.1"}]}]}]}`
	npmDedup   = `{"id":"CVE-1","affected":[{"package":{"name":"dedup","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]}`
	npmNoFix   = `{"id":"CVE-2","affected":[{"package":{"name":"nofix","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`
)

func TestPlanRanksAndAggregates(t *testing.T) {
	leftPad := func(project, sbom string, kev bool) Finding {
		f := osvFinding("pkg:npm/left-pad@1.0.0", "1.0.0", "CVE-2026-0001", "CRITICAL", npmLeftPad)
		f.Project, f.SBOMID = project, sbom
		f.KEV, f.Reachability, f.Depth = kev, "reachable", 1
		return f
	}
	other := osvFinding("pkg:npm/other@2.0.0", "2.0.0", "CVE-2026-0002", "LOW", npmOther)
	other.Project, other.SBOMID, other.Depth = "p3", "s3", 5

	plan := Plan([]Finding{leftPad("p1", "s1", true), leftPad("p2", "s2", false), other})
	if len(plan) != 2 {
		t.Fatalf("plan size = %d, want 2: %+v", len(plan), plan)
	}
	top := plan[0]
	if top.PackageKey != "npm/left-pad" {
		t.Fatalf("top option = %s, want npm/left-pad", top.PackageKey)
	}
	if top.ClosedCount != 1 || top.KEVClosed != 1 || top.ReachableClosed != 1 {
		t.Errorf("counts = closed %d, kev %d, reachable %d; want 1/1/1",
			top.ClosedCount, top.KEVClosed, top.ReachableClosed)
	}
	if top.SBOMCount != 2 || len(top.AffectedProjects) != 2 {
		t.Errorf("aggregation = %d SBOMs, %v projects; want 2 and [p1 p2]", top.SBOMCount, top.AffectedProjects)
	}
	if top.ResidualCount != 1 {
		t.Errorf("residual = %d, want 1 (the other finding)", top.ResidualCount)
	}
	if top.UpgradeType != "patch" {
		t.Errorf("upgrade type = %s, want patch", top.UpgradeType)
	}
	if plan[1].PackageKey != "npm/other" {
		t.Errorf("second option = %s, want npm/other", plan[1].PackageKey)
	}
}

// The same vulnerability seen in several SBOMs is one closed finding for risk
// purposes, not three.
func TestPlanDoesNotMultiplyRiskAcrossSBOMs(t *testing.T) {
	one := osvFinding("pkg:npm/dedup@1.0.0", "1.0.0", "CVE-1", "HIGH", npmDedup)
	one.Reachability, one.Depth = "reachable", 1
	two := one
	two.SBOMID = "s2"
	plan := Plan([]Finding{one, two})
	if len(plan) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	if plan[0].ClosedCount != 1 {
		t.Fatalf("closed = %d, want 1 distinct vulnerability", plan[0].ClosedCount)
	}
	if want := Risk(one); math.Abs(plan[0].RiskClosed-want) > 1e-9 {
		t.Fatalf("risk closed = %v, want %v (not doubled)", plan[0].RiskClosed, want)
	}
}

func TestPlanSkipsFindingsWithoutFix(t *testing.T) {
	f := osvFinding("pkg:npm/nofix@1.0.0", "1.0.0", "CVE-2", "HIGH", npmNoFix)
	if plan := Plan([]Finding{f}); len(plan) != 0 {
		t.Fatalf("plan = %+v, want empty for a finding with no fixed event", plan)
	}
}

func TestRisk(t *testing.T) {
	base := Finding{Severity: "CRITICAL", Reachability: "reachable", Depth: 1}
	cases := []struct {
		name string
		f    Finding
		want float64
	}{
		{"severity", base, 5.0},
		{"cvss refines severity", func() Finding { f := base; f.CVSS = 9.8; return f }(), 4.9},
		{"kev doubles", func() Finding { f := base; f.KEV = true; return f }(), 10.0},
		{"epss raises up to 1.5x", func() Finding { f := base; f.EPSS = 1; return f }(), 15.0},
	}
	for _, tc := range cases {
		if got := Risk(tc.f); math.Abs(got-tc.want) > 1e-9 {
			t.Errorf("Risk(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
	if Risk(Finding{Severity: "HIGH", Reachability: "not_reachable", Depth: 5}) >= Risk(Finding{Severity: "HIGH", Reachability: "reachable", Depth: 1}) {
		t.Error("an unreachable transitive finding should rank below a reachable direct one")
	}
}

func TestUpgradeType(t *testing.T) {
	cases := []struct{ current, target, purlType, want string }{
		{"1.2.3", "1.2.4", "npm", "patch"},
		{"1.2.3", "1.3.0", "npm", "minor"},
		{"1.2.3", "2.0.0", "npm", "major"},
		{"1:2.0.1-1", "2:2.0.1-1", "deb", "major"},
		{"1.2.3", "1.2.3", "npm", "unknown"},
		{"abc", "def", "npm", "unknown"},
	}
	for _, tc := range cases {
		if got := upgradeType(tc.current, tc.target, tc.purlType); got != tc.want {
			t.Errorf("upgradeType(%q, %q, %s) = %q, want %q", tc.current, tc.target, tc.purlType, got, tc.want)
		}
	}
}

func TestEcosystemMatches(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"Debian:12", "Debian:12", true},
		{"Debian", "Debian:12", true},
		{"Debian:12", "Debian", true},
		{"Debian:12", "Debian:11", false},
		{"Go", "go", true},
		{"npm", "Maven", false},
	}
	for _, tc := range cases {
		if got := ecosystemMatches(tc.a, tc.b); got != tc.want {
			t.Errorf("ecosystemMatches(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestPackageIdentity(t *testing.T) {
	cases := map[string]string{
		"pkg:golang/golang.org/x/net@v0.20.0":     "golang.org/x/net",
		"pkg:npm/%40scope/pkg@1.0.0":              "@scope/pkg",
		"pkg:maven/org.apache.commons/pool2@2.13": "org.apache.commons:pool2",
		"pkg:pypi/typing_extensions@4":            "typing_extensions",
	}
	for purlString, want := range cases {
		p, ok := purl.Parse(purlString)
		if !ok {
			t.Fatalf("parse %q", purlString)
		}
		if got, _ := packageIdentity(purlString, p); got != want {
			t.Errorf("packageIdentity(%q) = %q, want %q", purlString, got, want)
		}
	}
	if got := ecosystemFor("golang"); got != "Go" {
		t.Errorf("ecosystemFor(golang) = %q, want Go", got)
	}
}

// BenchmarkPlan is the 10k-finding shape the design targets: one project's
// register. The planner must stay linear in findings, not quadratic in pairs.
func BenchmarkPlan(b *testing.B) {
	records := []string{npmLeftPad, npmOther, npmDedup}
	findings := make([]Finding, 0, 10000)
	for i := 0; i < 10000; i++ {
		findings = append(findings, Finding{
			PURL:     "pkg:npm/pkg-" + string(rune('a'+i%26)) + "@1.0.0",
			Version:  "1.0.0",
			VulnID:   "CVE-" + string(rune('a'+i%26)),
			Severity: "HIGH",
			Depth:    uint16(i % 4),
			OSVJSON:  []byte(records[i%len(records)]),
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Plan(findings)
	}
}

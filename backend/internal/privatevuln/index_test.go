package privatevuln

import (
	"bytes"
	"log"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParse_RejectsPublicPrefixes(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		wantErr string
	}{
		{
			name:    "CVE prefix rejected",
			json:    `[{"id": "CVE-2024-1234", "summary": "test"}]`,
			wantErr: `cannot use public OSV prefix CVE-`,
		},
		{
			name:    "Lowercase cve prefix rejected",
			json:    `[{"id": "cve-2024-1234", "summary": "test"}]`,
			wantErr: `cannot use public OSV prefix CVE-`,
		},
		{
			name:    "GHSA prefix rejected",
			json:    `[{"id": "GHSA-xxxx-yyyy-zzzz", "summary": "test"}]`,
			wantErr: `cannot use public OSV prefix GHSA-`,
		},
		{
			name:    "PYSEC prefix rejected",
			json:    `[{"id": "PYSEC-2023-192", "summary": "test"}]`,
			wantErr: `cannot use public OSV prefix PYSEC-`,
		},
		{
			name:    "GO prefix rejected",
			json:    `[{"id": "GO-2024-0001", "summary": "test"}]`,
			wantErr: `cannot use public OSV prefix GO-`,
		},
		{
			name:    "RUSTSEC prefix rejected",
			json:    `[{"id": "RUSTSEC-2024-0001", "summary": "test"}]`,
			wantErr: `cannot use public OSV prefix RUSTSEC-`,
		},
		{
			name:    "MAL prefix rejected",
			json:    `[{"id": "MAL-2024-0001", "summary": "test"}]`,
			wantErr: `cannot use public OSV prefix MAL-`,
		},
		{
			name:    "DSA prefix rejected",
			json:    `[{"id": "DSA-5000-1", "summary": "test"}]`,
			wantErr: `cannot use public OSV prefix DSA-`,
		},
		{
			name:    "Spaces rejected",
			json:    `[{"id": "Security Bulletin 12", "summary": "test"}]`,
			wantErr: `invalid id`,
		},
		{
			name:    "Too long id rejected",
			json:    `[{"id": "` + strings.Repeat("A", 101) + `", "summary": "test"}]`,
			wantErr: `invalid id`,
		},
		{
			name:    "Empty id rejected",
			json:    `[{"id": "", "summary": "test"}]`,
			wantErr: `missing id`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.json), "test.json")
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestParse_ValidFormats(t *testing.T) {
	arrayJSON := `[
		{
			"id": "BOMHORT-2024-001",
			"summary": "Internal flaw in auth module",
			"affected": [
				{
					"package": {
						"name": "internal-auth",
						"ecosystem": "npm",
						"purl": "pkg:npm/internal-auth"
					},
					"ranges": [
						{
							"type": "SEMVER",
							"events": [
								{"introduced": "0"},
								{"fixed": "2.1.0"}
							]
						}
					]
				}
			]
		}
	]`

	idx, err := Parse([]byte(arrayJSON), "array.json")
	if err != nil {
		t.Fatalf("Parse array: %v", err)
	}
	if len(idx.Entries) != 1 || idx.Entries[0].ID != "BOMHORT-2024-001" {
		t.Fatalf("Entries = %+v", idx.Entries)
	}

	objectJSON := `{
		"version": "1.0",
		"vulnerabilities": [
			{
				"id": "ORG-SEC-2024-042",
				"summary": "Wrapper object test",
				"affected": [
					{
						"package": {
							"name": "core-lib",
							"ecosystem": "npm",
							"purl": "pkg:npm/core-lib"
						},
						"versions": ["1.0.0", "1.0.1"]
					}
				]
			}
		]
	}`

	idx2, err := Parse([]byte(objectJSON), "object.json")
	if err != nil {
		t.Fatalf("Parse object: %v", err)
	}
	if len(idx2.Entries) != 1 || idx2.Entries[0].ID != "ORG-SEC-2024-042" {
		t.Fatalf("Entries = %+v", idx2.Entries)
	}
}

func TestMatch_SemverAndVersions(t *testing.T) {
	doc := `[
		{
			"id": "BOMHORT-2024-001",
			"summary": "Flaw in lodash fork",
			"affected": [
				{
					"package": {
						"name": "lodash",
						"ecosystem": "npm",
						"purl": "pkg:npm/lodash"
					},
					"ranges": [
						{
							"type": "SEMVER",
							"events": [
								{"introduced": "0"},
								{"fixed": "4.17.21"}
							]
						}
					]
				}
			]
		},
		{
			"id": "BOMHORT-2024-002",
			"summary": "Targeted version flaw",
			"affected": [
				{
					"package": {
						"name": "custom-pkg",
						"ecosystem": "npm",
						"purl": "pkg:npm/custom-pkg"
					},
					"versions": ["1.5.0", "1.5.1"]
				}
			]
		}
	]`

	idx, err := Parse([]byte(doc), "test.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	purls := []string{
		"pkg:npm/lodash@4.17.15",   // should match BOMHORT-2024-001
		"pkg:npm/lodash@4.17.21",   // fixed version, should not match
		"pkg:npm/custom-pkg@1.5.0", // should match BOMHORT-2024-002
		"pkg:npm/custom-pkg@1.5.2", // not in versions list, should not match
		"pkg:npm/other-pkg@1.0.0",  // different package
	}

	findings := idx.Match(purls)
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}

	f1 := findings[0]
	if f1.PURL != "pkg:npm/lodash@4.17.15" || f1.Entry.ID != "BOMHORT-2024-001" {
		t.Errorf("f1 = %+v", f1)
	}
	if f1.Source != "private" {
		t.Errorf("f1.Source = %q, want 'private'", f1.Source)
	}
	if f1.FixedVersion != "4.17.21" {
		t.Errorf("f1.FixedVersion = %q, want '4.17.21'", f1.FixedVersion)
	}

	f2 := findings[1]
	if f2.PURL != "pkg:npm/custom-pkg@1.5.0" || f2.Entry.ID != "BOMHORT-2024-002" {
		t.Errorf("f2 = %+v", f2)
	}
	if f2.Source != "private" {
		t.Errorf("f2.Source = %q, want 'private'", f2.Source)
	}
}

func TestMatch_WithdrawnIgnored(t *testing.T) {
	doc := `[
		{
			"id": "BOMHORT-2024-999",
			"summary": "Withdrawn advisory",
			"withdrawn": "` + time.Now().UTC().Format(time.RFC3339) + `",
			"affected": [
				{
					"package": {
						"name": "pkg-a",
						"ecosystem": "npm",
						"purl": "pkg:npm/pkg-a"
					},
					"versions": ["1.0.0"]
				}
			]
		}
	]`

	idx, err := Parse([]byte(doc), "test.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	findings := idx.Match([]string{"pkg:npm/pkg-a@1.0.0"})
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for withdrawn advisory, got %d", len(findings))
	}
	if len(idx.Entries) != 1 {
		t.Errorf("Entries = %d, want 1", len(idx.Entries))
	}
	if len(idx.ActiveEntries) != 0 {
		t.Errorf("ActiveEntries = %d, want 0 (withdrawn excluded)", len(idx.ActiveEntries))
	}
}

func TestMatch_EcosystemAndLenientSemverAndVersionless(t *testing.T) {
	doc := `[
		{
			"id": "ACME-2026-002",
			"summary": "npm ecosystem range",
			"affected": [{
				"package": {"ecosystem": "npm", "name": "express"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.19.0"}]}]
			}]
		},
		{
			"id": "ACME-2026-003",
			"summary": "PyPI ecosystem range",
			"affected": [{
				"package": {"ecosystem": "PyPI", "name": "urllib3"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.32.0"}]}]
			}]
		},
		{
			"id": "ACME-2026-004",
			"summary": "Maven Final qualifier",
			"affected": [{
				"package": {"purl": "pkg:maven/org.example/core"},
				"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.5.1.Final"}]}]
			}]
		},
		{
			"id": "ACME-2026-005",
			"summary": "Four-part version range",
			"affected": [{
				"package": {"purl": "pkg:nuget/Foo.Bar"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.5.0.0"}, {"fixed": "1.5.0.2"}]}]
			}]
		},
		{
			"id": "ACME-2026-006",
			"summary": "All versions via introduced 0 matches versionless PURL",
			"affected": [{
				"package": {"purl": "pkg:golang/example.com/internal"},
				"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]
			}]
		}
	]`

	idx, err := Parse([]byte(doc), "test.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	purls := []string{
		"pkg:npm/express@4.18.2",                 // matches ACME-2026-002
		"pkg:npm/express@4.19.0",                 // fixed
		"pkg:pypi/urllib3@2.32.0rc1",             // pre-release < 2.32.0 -> matches ACME-2026-003
		"pkg:pypi/urllib3@2.32.0",                // fixed
		"pkg:maven/org.example/core@1.5.0.Final", // < 1.5.1.Final -> matches ACME-2026-004
		"pkg:nuget/Foo.Bar@1.5.0.1",              // between 1.5.0.0 and 1.5.0.2 -> matches ACME-2026-005
		"pkg:golang/example.com/internal",        // versionless with introduced:0 -> matches ACME-2026-006
		"pkg:npm/express",                        // versionless with bounded range -> must not match
	}

	findings := idx.Match(purls)
	got := make(map[string]string, len(findings))
	for _, f := range findings {
		got[f.Entry.ID] = f.PURL
	}

	want := map[string]string{
		"ACME-2026-002": "pkg:npm/express@4.18.2",
		"ACME-2026-003": "pkg:pypi/urllib3@2.32.0rc1",
		"ACME-2026-004": "pkg:maven/org.example/core@1.5.0.Final",
		"ACME-2026-005": "pkg:nuget/Foo.Bar@1.5.0.1",
		"ACME-2026-006": "pkg:golang/example.com/internal",
	}
	if len(got) != len(want) {
		t.Fatalf("matched %v, want %v", got, want)
	}
	for id, purl := range want {
		if got[id] != purl {
			t.Errorf("finding %s PURL = %q, want %q", id, got[id], purl)
		}
	}
}

func TestMatch_MaintainerVersionCases(t *testing.T) {
	doc := `[
		{
			"id": "CASE-1",
			"summary": "fixed 2.32.0",
			"affected": [{
				"package": {"ecosystem": "PyPI", "name": "pkg-a"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]
			}]
		},
		{
			"id": "CASE-2",
			"summary": "fixed 2.32.0.post1",
			"affected": [{
				"package": {"ecosystem": "PyPI", "name": "pkg-b"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0.post1"}]}]
			}]
		},
		{
			"id": "CASE-3",
			"summary": "fixed 2.32.0rc10",
			"affected": [{
				"package": {"ecosystem": "PyPI", "name": "pkg-c"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0rc10"}]}]
			}]
		},
		{
			"id": "CASE-4",
			"summary": "fixed 2.32.0rc9",
			"affected": [{
				"package": {"ecosystem": "PyPI", "name": "pkg-d"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0rc9"}]}]
			}]
		},
		{
			"id": "CASE-5",
			"summary": "fixed 2.0 (epoch test)",
			"affected": [{
				"package": {"ecosystem": "PyPI", "name": "pkg-e"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]
			}]
		},
		{
			"id": "CASE-5-REV",
			"summary": "fixed 1!1.0 (epoch test)",
			"affected": [{
				"package": {"ecosystem": "PyPI", "name": "pkg-e2"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1!1.0"}]}]
			}]
		},
		{
			"id": "CASE-6",
			"summary": "fixed 1.5.1",
			"affected": [{
				"package": {"purl": "pkg:maven/org.example/pkg-f"},
				"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.5.1"}]}]
			}]
		},
		{
			"id": "CASE-6-REV",
			"summary": "fixed 1.5.1.SP1",
			"affected": [{
				"package": {"purl": "pkg:maven/org.example/pkg-f2"},
				"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.5.1.SP1"}]}]
			}]
		}
	]`

	idx, err := Parse([]byte(doc), "cases.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	purls := []string{
		"pkg:pypi/pkg-a@2.32.0.post1",           // Case 1: fixed 2.32.0 vs 2.32.0.post1 -> not affected
		"pkg:pypi/pkg-b@2.32.0",                 // Case 2: fixed 2.32.0.post1 vs 2.32.0 -> affected
		"pkg:pypi/pkg-c@2.32.0rc9",              // Case 3: fixed 2.32.0rc10 vs 2.32.0rc9 -> affected
		"pkg:pypi/pkg-d@2.32.0rc10",             // Case 4: fixed 2.32.0rc9 vs 2.32.0rc10 -> not affected
		"pkg:pypi/pkg-e@1!1.0",                  // Case 5: fixed 2.0 vs 1!1.0 (PyPI epoch) -> not affected
		"pkg:pypi/pkg-e2@2.0",                   // Case 5 rev: fixed 1!1.0 vs 2.0 -> affected
		"pkg:maven/org.example/pkg-f@1.5.1.SP1", // Case 6: fixed 1.5.1 vs 1.5.1.SP1 -> not affected
		"pkg:maven/org.example/pkg-f2@1.5.1",    // Case 6 rev: fixed 1.5.1.SP1 vs 1.5.1 -> affected
	}

	findings := idx.Match(purls)
	matched := make(map[string]string)
	for _, f := range findings {
		matched[f.Entry.ID] = f.PURL
	}

	// Verify matches
	if _, ok := matched["CASE-1"]; ok {
		t.Errorf("CASE-1: 2.32.0.post1 should NOT be affected by fixed 2.32.0")
	}
	if purl, ok := matched["CASE-2"]; !ok || purl != "pkg:pypi/pkg-b@2.32.0" {
		t.Errorf("CASE-2: 2.32.0 should BE affected by fixed 2.32.0.post1, got %v", matched["CASE-2"])
	}
	if purl, ok := matched["CASE-3"]; !ok || purl != "pkg:pypi/pkg-c@2.32.0rc9" {
		t.Errorf("CASE-3: 2.32.0rc9 should BE affected by fixed 2.32.0rc10, got %v", matched["CASE-3"])
	}
	if _, ok := matched["CASE-4"]; ok {
		t.Errorf("CASE-4: 2.32.0rc10 should NOT be affected by fixed 2.32.0rc9")
	}
	if _, ok := matched["CASE-5"]; ok {
		t.Errorf("CASE-5: 1!1.0 should NOT be affected by fixed 2.0")
	}
	if purl, ok := matched["CASE-5-REV"]; !ok || purl != "pkg:pypi/pkg-e2@2.0" {
		t.Errorf("CASE-5-REV: 2.0 should BE affected by fixed 1!1.0, got %v", matched["CASE-5-REV"])
	}
	if _, ok := matched["CASE-6"]; ok {
		t.Errorf("CASE-6: 1.5.1.SP1 should NOT be affected by fixed 1.5.1")
	}
	if purl, ok := matched["CASE-6-REV"]; !ok || purl != "pkg:maven/org.example/pkg-f2@1.5.1" {
		t.Errorf("CASE-6-REV: 1.5.1 should BE affected by fixed 1.5.1.SP1, got %v", matched["CASE-6-REV"])
	}
}

func TestMatch_LogInjectionSanitizationAndDedup(t *testing.T) {
	doc := `[{
		"id": "ACME-2026-LOG",
		"summary": "Log injection test",
		"affected": [{
			"package": {"ecosystem": "npm", "name": "express"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}]
		}]
	}]`

	idx, err := Parse([]byte(doc), "test.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var buf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(origOut)

	// PURL with invalid version containing newline
	forgedPURL := "pkg:npm/express@x\n2026/11/26 00:00:00 ERROR: forged log line"
	// First match evaluation triggers the warning
	findings := idx.Match([]string{forgedPURL})
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for unparseable version, got %d", len(findings))
	}

	// Second match on the same index instance should be deduplicated by sync.Map
	findings2 := idx.Match([]string{forgedPURL})
	if len(findings2) != 0 {
		t.Errorf("expected 0 findings on second match, got %d", len(findings2))
	}

	logged := buf.String()
	if !strings.Contains(logged, strconv.Quote(forgedPURL)) {
		t.Errorf("expected quoted PURL %s in log output, got:\n%s", strconv.Quote(forgedPURL), logged)
	}
	if count := strings.Count(logged, "could not evaluate package"); count != 1 {
		t.Errorf("expected exactly 1 evaluation warning across repeated matches, got %d in:\n%s", count, logged)
	}
}

func TestParse_OrderabilityWarnings(t *testing.T) {
	var buf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(origOut)

	cleanDoc := `[
		{
			"id": "CLEAN-DEB",
			"summary": "deb comparator",
			"affected": [{"package": {"purl": "pkg:deb/debian/openssl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "3.0.11-1~deb12u2"}]}]}]
		},
		{
			"id": "CLEAN-RPM",
			"summary": "rpm comparator",
			"affected": [{"package": {"purl": "pkg:rpm/redhat/openssl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1:3.0.7-27.el9"}]}]}]
		},
		{
			"id": "CLEAN-APK",
			"summary": "apk comparator",
			"affected": [{"package": {"purl": "pkg:apk/alpine/busybox"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.36.1-r15"}]}]}]
		},
		{
			"id": "CLEAN-SEMVER-PRE",
			"summary": "strict semver pre-release",
			"affected": [{"package": {"purl": "pkg:npm/example"}, "ranges": [{"type": "SEMVER", "events": [{"fixed": "5.0.0-next.1"}]}]}]
		},
		{
			"id": "CLEAN-SEMVER-PSEUDO",
			"summary": "strict semver pseudo-version",
			"affected": [{"package": {"purl": "pkg:golang/example.com/mod"}, "ranges": [{"type": "SEMVER", "events": [{"fixed": "0.0.0-20230101000000-abcdef123456"}]}]}]
		},
		{
			"id": "CLEAN-PYPI-EPOCH",
			"summary": "PyPI epoch in lenient comparator",
			"affected": [{"package": {"ecosystem": "PyPI", "name": "pkg-epoch"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1!2.0"}]}]}]
		},
		{
			"id": "CLEAN-EXACT",
			"summary": "exact versions are not ordered",
			"affected": [{"package": {"purl": "pkg:npm/exact-pkg"}, "versions": ["1.2.3.vendor1"]}]
		}
	]`

	if _, err := Parse([]byte(cleanDoc), "clean.json"); err != nil {
		t.Fatalf("Parse cleanDoc: %v", err)
	}
	if logged := buf.String(); strings.Contains(logged, "cannot be ordered safely") {
		t.Errorf("unexpected orderability warning on safe versions:\n%s", logged)
	}

	buf.Reset()
	warnDoc := `[{
		"id": "WARN-UNKNOWN-TAG",
		"summary": "unknown lenient suffix",
		"affected": [{
			"package": {"ecosystem": "npm", "name": "custom-lib"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3.vendor1"}]}]
		}]
	}]`
	if _, err := Parse([]byte(warnDoc), "warn.json"); err != nil {
		t.Fatalf("Parse warnDoc: %v", err)
	}
	logged := buf.String()
	if !strings.Contains(logged, "cannot be ordered safely") || !strings.Contains(logged, `unknown suffix "vendor1"`) {
		t.Errorf("expected orderability warning for unknown lenient suffix, got:\n%s", logged)
	}
}

// "Final", "GA" and "RELEASE" name the plain release: Maven's version order
// treats them as aliases of the empty qualifier, so 1.5.0.Final and 1.5.0 are
// the same version whichever side of a range event carries the qualifier.
func TestMatch_FinalQualifierEqualsPlainRelease(t *testing.T) {
	doc := `[
		{
			"id": "FINAL-LAST-AFFECTED",
			"summary": "last_affected 1.5.0 covers 1.5.0.Final",
			"affected": [{
				"package": {"purl": "pkg:maven/org.example/pkg-a"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.5.0"}]}]
			}]
		},
		{
			"id": "FINAL-INTRODUCED",
			"summary": "introduced 1.5.0.RELEASE covers 1.5.0.GA",
			"affected": [{
				"package": {"purl": "pkg:maven/org.example/pkg-b"},
				"ranges": [{"type": "SEMVER", "events": [{"introduced": "1.5.0.RELEASE"}, {"fixed": "1.6.0.RELEASE"}]}]
			}]
		},
		{
			"id": "FINAL-FIXED",
			"summary": "fixed 1.5.0.Final means 1.5.0 is fixed",
			"affected": [{
				"package": {"purl": "pkg:maven/org.example/pkg-c"},
				"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.5.0.Final"}]}]
			}]
		}
	]`

	idx, err := Parse([]byte(doc), "final.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	findings := idx.Match([]string{
		"pkg:maven/org.example/pkg-a@1.5.0.Final", // == last_affected 1.5.0 -> affected
		"pkg:maven/org.example/pkg-b@1.5.0.GA",    // == introduced 1.5.0.RELEASE -> affected
		"pkg:maven/org.example/pkg-c@1.5.0",       // == fixed 1.5.0.Final -> not affected
	})
	matched := make(map[string]bool, len(findings))
	for _, f := range findings {
		matched[f.Entry.ID] = true
	}

	if !matched["FINAL-LAST-AFFECTED"] {
		t.Errorf("FINAL-LAST-AFFECTED: 1.5.0.Final should BE affected by last_affected 1.5.0")
	}
	if !matched["FINAL-INTRODUCED"] {
		t.Errorf("FINAL-INTRODUCED: 1.5.0.GA should BE affected by introduced 1.5.0.RELEASE")
	}
	if matched["FINAL-FIXED"] {
		t.Errorf("FINAL-FIXED: 1.5.0 should NOT be affected by fixed 1.5.0.Final")
	}

	// The qualifier must not disturb the order around the release.
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.5.0", "1.5.0.Final", 0},
		{"1.5.0.Final", "1.5.0.GA", 0},
		{"1.5.0.RC1", "1.5.0.Final", -1},
		{"1.5.0.Final", "1.5.0.SP1", -1},
		{"1.5.0.Final", "1.5.1", -1},
	} {
		got, ok := comparePrivateSemver(c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("comparePrivateSemver(%q, %q) = %d, %v; want %d, true", c.a, c.b, got, ok, c.want)
		}
	}
}

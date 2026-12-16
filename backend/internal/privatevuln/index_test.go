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

func TestMatch_BinaryUpstreamRedHatAndEpoch(t *testing.T) {
	raw := `[
		{
			"id": "CORP-DEB-SRC",
			"affected": [{
				"package": {"ecosystem": "Debian:12", "name": "openssl"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u2"}]}]
			}]
		},
		{
			"id": "CORP-APK-SRC",
			"affected": [{
				"package": {"ecosystem": "Alpine:v3.19", "name": "openssl"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.1.4-r2"}]}]
			}]
		},
		{
			"id": "CORP-REDHAT",
			"affected": [{
				"package": {"ecosystem": "Red Hat:enterprise_linux:9::baseos", "name": "expat"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.5.0-2.el9_4"}]}]
			}]
		},
		{
			"id": "CORP-DEB-EPOCH",
			"affected": [{
				"package": {"ecosystem": "Debian:12", "name": "libcap2"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.66-4+deb12u1"}]}]
			}]
		},
		{
			"id": "CORP-RPM-EPOCH",
			"affected": [{
				"package": {"ecosystem": "Red Hat:enterprise_linux:9::baseos", "name": "openssl-libs"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.5.10-1.el9_9"}]}]
			}]
		},
		{
			"id": "CORP-DEB-BIN",
			"affected": [{
				"package": {"purl": "pkg:deb/debian/libssl3", "ecosystem": "Debian:12"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.12-1"}]}]
			}]
		}
	]`
	idx, err := Parse([]byte(raw), "private.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	gotIDs := func(purl string) map[string]bool {
		out := map[string]bool{}
		for _, f := range idx.Match([]string{purl}) {
			out[f.Entry.ID] = true
		}
		return out
	}

	// Binary deb package with ?upstream= matches both binary-keyed and source-keyed advisories.
	debOpen := "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?distro=debian-12.7&upstream=openssl"
	if got := gotIDs(debOpen); !got["CORP-DEB-SRC"] || !got["CORP-DEB-BIN"] || len(got) != 2 {
		t.Errorf("Match(%q) = %v, want CORP-DEB-SRC and CORP-DEB-BIN", debOpen, got)
	}

	// Binary source version in ?upstream=name@ver overrides the binary version for source advisories.
	debSrcFixed := "pkg:deb/debian/libssl3@1.0?distro=debian-12.7&upstream=openssl%403.0.11-1~deb12u2"
	if got := gotIDs(debSrcFixed); got["CORP-DEB-SRC"] || !got["CORP-DEB-BIN"] {
		t.Errorf("Match(%q) = %v, want only CORP-DEB-BIN (CORP-DEB-SRC fixed by upstream version)", debSrcFixed, got)
	}

	// Alpine binary ?upstream= package matches Alpine source advisory while respecting distro release.
	apkOpen := "pkg:apk/alpine/libcrypto3@3.1.4-r1?distro=alpine-3.19.1&upstream=openssl"
	if got := gotIDs(apkOpen); !got["CORP-APK-SRC"] || len(got) != 1 {
		t.Errorf("Match(%q) = %v, want only CORP-APK-SRC", apkOpen, got)
	}
	apkOtherRel := "pkg:apk/alpine/libcrypto3@3.1.4-r1?distro=alpine-3.18.4&upstream=openssl"
	if got := gotIDs(apkOtherRel); len(got) != 0 {
		t.Errorf("Match(%q) = %v, want empty (wrong Alpine release)", apkOtherRel, got)
	}

	// RHEL/CentOS RPM PURLs match Red Hat ecosystem advisories.
	rhelOpen := "pkg:rpm/rhel/expat@2.5.0-1.el9?distro=rhel-9.2"
	if got := gotIDs(rhelOpen); !got["CORP-REDHAT"] || len(got) != 1 {
		t.Errorf("Match(%q) = %v, want only CORP-REDHAT", rhelOpen, got)
	}
	rhelFixed := "pkg:rpm/rhel/expat@2.5.0-2.el9_4?distro=rhel-9.2"
	if got := gotIDs(rhelFixed); len(got) != 0 {
		t.Errorf("Match(%q) = %v, want empty (fixed)", rhelFixed, got)
	}
	centosWrongRel := "pkg:rpm/centos/expat@2.5.0-1.el8?distro=centos-8"
	if got := gotIDs(centosWrongRel); len(got) != 0 {
		t.Errorf("Match(%q) = %v, want empty (RHEL 9 advisory must not hit centos-8)", centosWrongRel, got)
	}

	// Debian ?epoch= qualifier is folded in so patched epoch=1 packages are not falsely flagged.
	debEpochFixed := "pkg:deb/debian/libcap2@2.66-4+deb12u3+b1?distro=debian-12&epoch=1"
	if got := gotIDs(debEpochFixed); len(got) != 0 {
		t.Errorf("Match(%q) = %v, want empty (epoch=1 fixed)", debEpochFixed, got)
	}
	debEpochOpen := "pkg:deb/debian/libcap2@2.66-1?distro=debian-12&epoch=1"
	if got := gotIDs(debEpochOpen); !got["CORP-DEB-EPOCH"] || len(got) != 1 {
		t.Errorf("Match(%q) = %v, want only CORP-DEB-EPOCH", debEpochOpen, got)
	}

	// RPM ?epoch= qualifier is folded in alongside rhel -> redhat normalization.
	rpmEpochOpen := "pkg:rpm/rhel/openssl-libs@3.5.9-1.el9_9?distro=rhel-9.9&epoch=1"
	if got := gotIDs(rpmEpochOpen); !got["CORP-RPM-EPOCH"] || len(got) != 1 {
		t.Errorf("Match(%q) = %v, want only CORP-RPM-EPOCH", rpmEpochOpen, got)
	}
	rpmEpochFixed := "pkg:rpm/rhel/openssl-libs@3.5.10-1.el9_9?distro=rhel-9.9&epoch=1"
	if got := gotIDs(rpmEpochFixed); len(got) != 0 {
		t.Errorf("Match(%q) = %v, want empty (epoch=1 fixed)", rpmEpochFixed, got)
	}
}

func TestMatch_ExactVersionsWithEpoch(t *testing.T) {
	raw := `[
		{
			"id": "CORP-VER-EPOCH",
			"affected": [{
				"package": {"ecosystem": "Debian:12", "name": "libcap2"},
				"versions": ["1:2.66-1"]
			}]
		},
		{
			"id": "CORP-VER-RAW",
			"affected": [{
				"package": {"ecosystem": "Debian:12", "name": "libcap2"},
				"versions": ["2.66-1"]
			}]
		}
	]`
	idx, err := Parse([]byte(raw), "private.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	got := map[string]bool{}
	for _, f := range idx.Match([]string{"pkg:deb/debian/libcap2@2.66-1?distro=debian-12&epoch=1"}) {
		got[f.Entry.ID] = true
	}
	if !got["CORP-VER-EPOCH"] || !got["CORP-VER-RAW"] || len(got) != 2 {
		t.Fatalf("Match exact versions with epoch = %v, want both CORP-VER-EPOCH and CORP-VER-RAW", got)
	}
}

func TestMatch_BinaryAndSourceInSameAdvisoryPrecedenceAndDedup(t *testing.T) {
	raw := `[
		{
			"id": "CORP-BIN-AND-SRC",
			"affected": [
				{
					"package": {"purl": "pkg:deb/debian/libssl3", "ecosystem": "Debian:12"},
					"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u2"}]}]
				},
				{
					"package": {"ecosystem": "Debian:12", "name": "openssl"},
					"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u9"}]}]
				}
			]
		}
	]`
	idx, err := Parse([]byte(raw), "private.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	p := "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?distro=debian-12.7&upstream=openssl"
	got := idx.Match([]string{p})
	if len(got) != 1 {
		t.Fatalf("Match(%q) returned %d findings (%+v), want 1 deduplicated finding", p, len(got), got)
	}
	if got[0].Entry.ID != "CORP-BIN-AND-SRC" || got[0].FixedVersion != "3.0.11-1~deb12u2" {
		t.Fatalf("got finding = %+v, want CORP-BIN-AND-SRC with binary fixed version 3.0.11-1~deb12u2", got[0])
	}
}

func TestMatch_RockyNamespaceNormalization(t *testing.T) {
	raw := `[
		{
			"id": "CORP-ROCKY-9",
			"affected": [{
				"package": {"ecosystem": "Rocky Linux:9", "name": "glibc"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.34-100.el9_4"}]}]
			}]
		},
		{
			"id": "CORP-ROCKY-BOTH",
			"affected": [
				{
					"package": {"purl": "pkg:rpm/rocky/glibc", "ecosystem": "Rocky Linux:9"},
					"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.34-105.el9_4"}]}]
				},
				{
					"package": {"ecosystem": "Rocky Linux:9", "name": "glibc"},
					"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.34-199.el9_4"}]}]
				}
			]
		}
	]`
	idx, err := Parse([]byte(raw), "private.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	openPURL := "pkg:rpm/rocky/glibc@2.34-83.el9?distro=rocky-9.4"
	got := idx.Match([]string{openPURL})
	byID := map[string]string{}
	for _, f := range got {
		byID[f.Entry.ID] = f.FixedVersion
	}
	if len(got) != 2 || byID["CORP-ROCKY-9"] != "2.34-100.el9_4" || byID["CORP-ROCKY-BOTH"] != "2.34-105.el9_4" {
		t.Fatalf("Match(%q) = %+v, want CORP-ROCKY-9 (2.34-100.el9_4) and deduplicated CORP-ROCKY-BOTH (2.34-105.el9_4)", openPURL, got)
	}

	fixedPURL := "pkg:rpm/rocky/glibc@2.34-100.el9_4?distro=rocky-9.4"
	for _, f := range idx.Match([]string{fixedPURL}) {
		if f.Entry.ID == "CORP-ROCKY-9" {
			t.Errorf("Match(%q) should not report fixed CORP-ROCKY-9", fixedPURL)
		}
	}

	wrongRel := "pkg:rpm/rocky/glibc@2.34-83.el8?distro=rocky-8"
	if got := idx.Match([]string{wrongRel}); len(got) != 0 {
		t.Errorf("Match(%q) = %+v, want empty (Rocky Linux:9 advisory must not hit rocky-8)", wrongRel, got)
	}
}

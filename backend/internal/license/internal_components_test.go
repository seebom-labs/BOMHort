package license

import (
	"strings"
	"testing"
)

func TestParseInternalComponents_DefaultsAndMatching(t *testing.T) {
	raw := []byte(`{
		"description": "Acme Corp first-party packages",
		"rules": [
			{
				"purl_pattern": "pkg:golang/github.com/acme/*",
				"license": "LicenseRef-Acme-Proprietary",
				"vulnerability_lookup": false
			},
			{
				"purl_pattern": "pkg:npm/@acme/*"
			},
			{
				"purl_pattern": "pkg:maven/com.acme/*",
				"license": "Apache-2.0",
				"vulnerability_lookup": true
			}
		]
	}`)

	idx, err := ParseInternalComponents(raw, "test.json")
	if err != nil {
		t.Fatalf("ParseInternalComponents failed: %v", err)
	}
	if idx.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", idx.Len())
	}

	// Go nested subpackage with version and qualifiers.
	rule, ok := idx.Match("pkg:golang/github.com/acme/platform/auth@v1.4.2?goos=linux#cmd")
	if !ok {
		t.Fatal("expected Go subpackage to match")
	}
	if rule.EffectiveLicense() != "LicenseRef-Acme-Proprietary" || rule.LookupVulnerabilities() {
		t.Errorf("go rule = %+v, want LicenseRef-Acme-Proprietary vulnLookup=false", rule)
	}

	// Scoped npm PURL (both raw @ and %40-encoded) with default license and default vulnerability_lookup=false.
	for _, purl := range []string{"pkg:npm/@acme/ui-kit@2.1.0", "pkg:npm/%40acme/ui-kit@2.1.0", "pkg:npm/@acme/ui-kit"} {
		r, matched := idx.Match(purl)
		if !matched {
			t.Fatalf("expected %s to match", purl)
		}
		if r.EffectiveLicense() != DefaultInternalLicense {
			t.Errorf("%s license = %q, want %q", purl, r.EffectiveLicense(), DefaultInternalLicense)
		}
		if r.LookupVulnerabilities() {
			t.Errorf("%s LookupVulnerabilities() = true, want default false", purl)
		}
	}

	// Maven rule with vulnerability_lookup=true.
	mv, ok := idx.Match("pkg:maven/com.acme/payments-core@3.0.0")
	if !ok || mv.EffectiveLicense() != "Apache-2.0" || !mv.LookupVulnerabilities() {
		t.Errorf("maven rule = (%+v, %v), want Apache-2.0 vulnLookup=true", mv, ok)
	}

	// Unrelated third-party package must not match.
	if _, ok := idx.Match("pkg:golang/github.com/other/lib@v1.0.0"); ok {
		t.Error("third-party package should not match")
	}
	if _, ok := idx.Match(""); ok {
		t.Error("empty PURL should not match")
	}
}

func TestParseInternalComponents_ValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"invalid JSON", `{not json`, "parse internal components"},
		{"unknown field", `{"rules":[{"purl_pattern":"pkg:npm/@acme/*","extra":1}]}`, "unknown field"},
		{"empty pattern", `{"rules":[{"purl_pattern":"  "}]}`, "must not be empty"},
		{"missing pkg prefix", `{"rules":[{"purl_pattern":"github.com/acme/*"}]}`, "must start with pkg:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseInternalComponents([]byte(tc.body), "bad.json")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestCheckWithExceptionsAndSources_InternalCategory(t *testing.T) {
	names := []string{"acme-auth", "unknown-dep", "mit-dep"}
	lics := []string{"LicenseRef-Acme-Proprietary", "NOASSERTION", "MIT"}
	sources := []string{SourceInternal, ReasonNotPublished, SourceDeclared}

	results := CheckWithExceptionsAndSources(names, lics, sources, nil)
	byLic := make(map[string]Result, len(results))
	for _, r := range results {
		byLic[r.LicenseID] = r
	}

	intRes, ok := byLic["LicenseRef-Acme-Proprietary"]
	if !ok {
		t.Fatalf("missing internal license result in %+v", results)
	}
	if intRes.Category != CategoryInternal || intRes.PackageCount != 1 || len(intRes.NonCompliantPackages) != 0 {
		t.Errorf("internal result = %+v, want category=internal count=1 nonCompliant=0", intRes)
	}

	unkRes, ok := byLic["NOASSERTION"]
	if !ok || unkRes.Category != CategoryUnknown || len(unkRes.NonCompliantPackages) != 1 {
		t.Errorf("unknown result = %+v, want category=unknown nonCompliant=1", unkRes)
	}

	if IsUnresolvedReason(SourceInternal) {
		t.Error("SourceInternal must not be an unresolved reason")
	}
}

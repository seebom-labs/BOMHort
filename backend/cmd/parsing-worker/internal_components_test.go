package main

import (
	"context"
	"slices"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/license"
)

func TestResolvePackageLicenses_InternalRulesSkipExternalLookups(t *testing.T) {
	idx, err := license.ParseInternalComponents([]byte(`{
		"rules": [
			{"purl_pattern": "pkg:golang/github.com/acme/*", "license": "LicenseRef-Acme-Proprietary"},
			{"purl_pattern": "pkg:npm/@acme/*"}
		]
	}`), "internal-components.json")
	if err != nil {
		t.Fatal(err)
	}

	var githubCalls []string
	ghLookup := func(_ context.Context, purl string) (string, error) {
		githubCalls = append(githubCalls, purl)
		return "MIT", nil
	}

	purls := []string{
		"pkg:golang/github.com/acme/auth@v1.0.0",
		"pkg:npm/@acme/ui@2.0.0",
		"pkg:golang/github.com/other/lib@v1.2.3",
	}
	licenses := []string{"NOASSERTION", "NOASSERTION", "NOASSERTION"}

	sources, counts, err := resolvePackageLicenses(context.Background(), ghLookup, nil, purls, licenses, nil, nil, idx)
	if err != nil {
		t.Fatalf("resolvePackageLicenses error: %v", err)
	}

	// Internal packages must never reach external GitHub/registry lookups.
	if !slices.Equal(githubCalls, []string{"pkg:golang/github.com/other/lib@v1.2.3"}) {
		t.Errorf("githubCalls = %v, want only third-party package", githubCalls)
	}
	if licenses[0] != "LicenseRef-Acme-Proprietary" || sources[0] != license.SourceInternal {
		t.Errorf("pkg 0 = (%q, %q), want (LicenseRef-Acme-Proprietary, internal)", licenses[0], sources[0])
	}
	if licenses[1] != license.DefaultInternalLicense || sources[1] != license.SourceInternal {
		t.Errorf("pkg 1 = (%q, %q), want (%q, internal)", licenses[1], sources[1], license.DefaultInternalLicense)
	}
	if licenses[2] != "MIT" || sources[2] != license.SourceGitHub {
		t.Errorf("pkg 2 = (%q, %q), want (MIT, github)", licenses[2], sources[2])
	}
	if counts[license.SourceInternal] != 2 {
		t.Errorf("counts[internal] = %d, want 2", counts[license.SourceInternal])
	}
}

func TestFilterOSVPURLs_RespectsVulnerabilityLookupFlag(t *testing.T) {
	idx, err := license.ParseInternalComponents([]byte(`{
		"rules": [
			{"purl_pattern": "pkg:golang/github.com/acme/*"},
			{"purl_pattern": "pkg:npm/@acme/public-*", "vulnerability_lookup": true}
		]
	}`), "internal-components.json")
	if err != nil {
		t.Fatal(err)
	}

	all := []string{
		"pkg:golang/github.com/acme/private@v1.0.0",
		"pkg:npm/@acme/public-sdk@1.2.0",
		"pkg:npm/lodash@4.17.21",
		"",
	}
	got, skipped := filterOSVPURLs(all, idx)
	want := []string{"pkg:npm/@acme/public-sdk@1.2.0", "pkg:npm/lodash@4.17.21"}
	if !slices.Equal(got, want) || skipped != 1 {
		t.Errorf("filterOSVPURLs = (%v, %d), want (%v, 1)", got, skipped, want)
	}
}

func TestApplyInternalRulesRetroactive(t *testing.T) {
	idx, err := license.ParseInternalComponents([]byte(`{
		"rules": [{"purl_pattern": "pkg:npm/@acme/*", "license": "LicenseRef-Acme"}]
	}`), "internal-components.json")
	if err != nil {
		t.Fatal(err)
	}

	purls := []string{"pkg:npm/@acme/core@1.0.0", "pkg:npm/express@4.18.0"}
	lics := []string{"NOASSERTION", "MIT"}
	srcs := []string{license.ReasonNotPublished, license.SourceDeclared}

	outLics, outSrcs, changed := applyInternalRulesRetroactive(purls, lics, srcs, idx)
	if !changed {
		t.Fatal("expected changed=true")
	}
	if outLics[0] != "LicenseRef-Acme" || outSrcs[0] != license.SourceInternal {
		t.Errorf("relabeled pkg 0 = (%q, %q)", outLics[0], outSrcs[0])
	}
	if outLics[1] != "MIT" || outSrcs[1] != license.SourceDeclared {
		t.Errorf("third-party pkg 1 mutated: (%q, %q)", outLics[1], outSrcs[1])
	}

	// Second pass is idempotent.
	_, _, changed2 := applyInternalRulesRetroactive(purls, outLics, outSrcs, idx)
	if changed2 {
		t.Error("expected second retroactive pass to report changed=false")
	}
}

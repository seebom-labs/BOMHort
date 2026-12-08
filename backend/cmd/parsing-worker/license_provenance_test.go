package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/config"
	gh "github.com/seebom-labs/bomhort/backend/internal/github"
	"github.com/seebom-labs/bomhort/backend/internal/license"
)

// plainResolver resolves nothing and does not implement explainer.
type plainResolver struct{}

func (plainResolver) Resolve(context.Context, string) string { return "" }
func (plainResolver) PreloadCache(map[string]string)         {}
func (plainResolver) CacheEntries() map[string]string        { return nil }

func TestPurlType(t *testing.T) {
	tests := map[string]string{
		"pkg:npm/left-pad@1.0.0":       "npm",
		"pkg:Maven/org.x/y@1":          "maven",
		"pkg:generic/libc.so.6?x=1":    "generic",
		"pkg:golang":                   "golang",
		"npm/left-pad":                 "",
		"":                             "",
		"pkg:composer/vendor/name@dev": "composer",
	}
	for purl, want := range tests {
		if got := purlType(purl); got != want {
			t.Errorf("purlType(%q) = %q, want %q", purl, got, want)
		}
	}
}

func TestUnresolvedReasonPrecedence(t *testing.T) {
	depsdev := registryResolver{"depsdev", &fakeRegistry{prefixes: []string{"pkg:pypi/", "pkg:cargo/"}, known: map[string]outcome{
		"pkg:pypi/a@1": {reason: license.ReasonNoLicenseUpstream},
		"pkg:pypi/b@1": {reason: license.ReasonNoLicenseUpstream},
	}}}
	pypi := registryResolver{"pypi", &fakeRegistry{prefixes: []string{"pkg:pypi/"}, known: map[string]outcome{
		"pkg:pypi/a@1": {reason: license.ReasonNotPublished},
		"pkg:pypi/b@1": {}, // handled, but no reason: must not erase depsdev's
	}}}
	clearlydefined := registryResolver{"clearlydefined", &fakeRegistry{prefixes: []string{"pkg:gem/"}, known: map[string]outcome{
		"pkg:gem/rack@3.0.8": {reason: license.ReasonNotHarvested},
	}}}
	resolvers := []registryResolver{depsdev, {"plain", plainResolver{}}, pypi, clearlydefined}

	tests := []struct {
		name   string
		purl   string
		isRoot bool
		want   string
	}{
		{"root beats everything", "pkg:pypi/a@1", true, license.ReasonFirstParty},
		{"root without purl", "", true, license.ReasonFirstParty},
		{"yarn workspace", "pkg:npm/%40acme/web@0.0.0-use.local", false, license.ReasonFirstParty},
		{"maven project module", "pkg:maven/${project.groupId}/core@1", false, license.ReasonFirstParty},
		{"no purl", "", false, license.ReasonNoPURL},
		{"uncovered ecosystem", "pkg:deb/debian/libc6@2.36", false, license.ReasonUnsupported},
		{"not a purl", "left-pad", false, license.ReasonUnsupported},
		{"later resolver is more specific", "pkg:pypi/a@1", false, license.ReasonNotPublished},
		{"empty reason does not override", "pkg:pypi/b@1", false, license.ReasonNoLicenseUpstream},
		{"covered but nobody explains", "pkg:cargo/c@1", false, license.ReasonUnresolved},
		{"covered, no resolver at all", "pkg:nuget/D@1", false, license.ReasonUnresolved},
		{"gem keeps the resolver's reason", "pkg:gem/rack@3.0.8", false, license.ReasonNotHarvested},
		{"gem nobody explains", "pkg:gem/rake@13.1.0", false, license.ReasonUnresolved},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := unresolvedReason(resolvers, tt.purl, tt.isRoot); got != tt.want {
				t.Errorf("unresolvedReason(%q, root=%v) = %q, want %q", tt.purl, tt.isRoot, got, tt.want)
			}
		})
	}
}

// TestCoveredPURLTypesMatchResolvers fails when a resolver looks up a PURL type
// that coveredPURLTypes does not list. A package of that type that stays
// unknown would be reported as unsupported-ecosystem although a resolver
// covered it, and the resolver's own reason would be dropped.
func TestCoveredPURLTypesMatchResolvers(t *testing.T) {
	// One well-formed purl per type of the PURL specification.
	probes := []string{
		"pkg:alpm/arch/pacman@6.0.2-11",
		"pkg:apk/alpine/busybox@1.36.1-r15",
		"pkg:bitbucket/birkenfeld/pygments-main@244fd47e07d1",
		"pkg:bitnami/wordpress@6.2.0",
		"pkg:cargo/rand@0.8.5",
		"pkg:cocoapods/AFNetworking@4.0.1",
		"pkg:composer/monolog/monolog@3.5.0",
		"pkg:conan/openssl@3.0.3",
		"pkg:conda/absl-py@0.4.1",
		"pkg:cpan/DROLSKY/DateTime@1.55",
		"pkg:cran/A3@1.0.0",
		"pkg:deb/debian/curl@7.50.3-1",
		"pkg:docker/library/debian@sha256%3A244fd47e07d1",
		"pkg:gem/rack@3.0.8",
		"pkg:generic/openssl@1.1.10g",
		"pkg:github/package-url/purl-spec@244fd47e07d1",
		"pkg:golang/github.com/spf13/cobra@v1.8.0",
		"pkg:hackage/3d-graphics-examples@0.0.0.2",
		"pkg:hex/jason@1.4.1",
		"pkg:huggingface/distilbert-base-uncased@043235d6088e",
		"pkg:luarocks/luasocket@3.1.0-1",
		"pkg:maven/org.apache.commons/commons-lang3@3.14.0",
		"pkg:mlflow/creditfraud@3",
		"pkg:npm/left-pad@1.3.0",
		"pkg:nuget/Newtonsoft.Json@13.0.3",
		"pkg:oci/debian@sha256%3A244fd47e07d1",
		"pkg:pub/characters@1.2.0",
		"pkg:pypi/requests@2.31.0",
		"pkg:qpkg/blackberry/com.qnx.sdp@7.0.0",
		"pkg:rpm/fedora/curl@7.50.3-1.fc25",
		"pkg:swid/Acme/example.com/Enterprise%2BServer@1.0.0",
		"pkg:swift/github.com/Alamofire/Alamofire@5.4.3",
	}
	resolvers := buildRegistryResolvers(&config.Config{}, nil)
	for _, purl := range probes {
		for _, rr := range resolvers {
			ex, ok := rr.resolver.(explainer)
			if !ok {
				continue
			}
			if handled, _, _ := ex.Explain(purl); handled && !coveredPURLTypes[purlType(purl)] {
				t.Errorf("%s resolver looks up %s, but coveredPURLTypes has no %q", rr.name, purl, purlType(purl))
			}
		}
	}
}

func TestResolvePackageLicenses(t *testing.T) {
	purls := []string{
		"pkg:golang/github.com/acme/declared@v1",
		"pkg:golang/github.com/acme/lib@v1",
		"pkg:golang/github.com/acme/freetext@v1",
		"pkg:npm/from-npm@1.0.0",
		"",
	}
	licenses := []string{"Apache-2.0", "NOASSERTION", "", "NONE", "NOASSERTION", "NOASSERTION"} // one more license than purls

	githubCalls := map[string]int{}
	github := func(_ context.Context, purl string) (string, error) {
		githubCalls[purl]++
		switch purl {
		case "pkg:golang/github.com/acme/lib@v1":
			return "MIT", nil
		case "pkg:golang/github.com/acme/freetext@v1":
			return "Apache License 2.0", nil
		}
		return "", nil
	}
	npm := registryResolver{"npm", &fakeRegistry{prefixes: []string{"pkg:npm/"}, known: map[string]outcome{
		"pkg:npm/from-npm@1.0.0": {license: "ISC", latest: true},
	}}}

	sources, counts, err := resolvePackageLicenses(context.Background(), github, []registryResolver{npm}, purls, licenses, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	wantLic := []string{"Apache-2.0", "MIT", "Apache-2.0", "ISC", "NOASSERTION", "NOASSERTION"}
	wantSrc := []string{"declared", "github", "github+normalized", "npm+latest", license.ReasonNoPURL, license.ReasonNoPURL}
	for i := range wantLic {
		if licenses[i] != wantLic[i] || sources[i] != wantSrc[i] {
			t.Errorf("package %d: (%q, %q), want (%q, %q)", i, licenses[i], sources[i], wantLic[i], wantSrc[i])
		}
	}
	if githubCalls["pkg:golang/github.com/acme/declared@v1"] != 0 {
		t.Error("GitHub was asked about a package with a declared license")
	}
	if counts["github"] != 2 || counts["npm"] != 1 {
		t.Errorf("counts = %v, want github:2 npm:1", counts)
	}
}

func TestResolvePackageLicensesWithoutGitHub(t *testing.T) {
	licenses := []string{"NOASSERTION", "GPL-2.0+"}
	sources, counts, _ := resolvePackageLicenses(context.Background(), nil, nil,
		[]string{"pkg:cargo/c@1", "pkg:cargo/d@1"}, licenses, []uint32{}, nil)
	if sources[0] != license.ReasonUnresolved || sources[1] != "declared+normalized" || licenses[1] != "GPL-2.0-or-later" {
		t.Errorf("got licenses %v sources %v", licenses, sources)
	}
	if len(counts) != 0 {
		t.Errorf("counts = %v, want none", counts)
	}
}

func TestResolvePackageLicenses_SkipsPrivatePrefixesBeforeExternalResolvers(t *testing.T) {
	purl := "pkg:npm/%40acme-private/billing@1.0.0"
	githubCalls := 0
	github := func(context.Context, string) (string, error) {
		githubCalls++
		return "MIT", nil
	}
	npm := &fakeResolver{prefix: "pkg:npm/", known: map[string]string{purl: "ISC"}}
	licenses := []string{"NOASSERTION"}

	_, _, err := resolvePackageLicenses(context.Background(), github, []registryResolver{{"npm", npm}},
		[]string{purl}, licenses, nil, []string{"pkg:npm/%40acme-private/"})
	if err != nil {
		t.Fatal(err)
	}
	if githubCalls != 0 || npm.calls != 0 {
		t.Fatalf("private package reached external resolvers: GitHub calls=%d, npm calls=%d", githubCalls, npm.calls)
	}
	if licenses[0] != "NOASSERTION" {
		t.Errorf("private package license = %q, want unchanged NOASSERTION", licenses[0])
	}
}

// A rate-limited GitHub lookup must abort resolution: no later resolver may
// answer for a package GitHub was never able to look at, and nothing may be
// inserted for the SBOM. The job is deferred by the caller.
func TestResolvePackageLicenses_GitHubRateLimitAborts(t *testing.T) {
	purls := []string{
		"pkg:golang/github.com/acme/declared@v1",
		"pkg:golang/github.com/google/licenseclassifier/v2@v2.0.0",
		"pkg:npm/from-npm@1.0.0",
	}
	licenses := []string{"Apache-2.0", "NOASSERTION", "NOASSERTION"}

	github := func(_ context.Context, purl string) (string, error) {
		return "", gh.ErrRateLimited
	}
	registryCalls := 0
	npm := registryResolver{"npm", &fakeRegistry{prefixes: []string{"pkg:npm/"}, known: map[string]outcome{
		"pkg:npm/from-npm@1.0.0": {license: "ISC"},
	}, onLookup: func() { registryCalls++ }}}

	sources, counts, err := resolvePackageLicenses(context.Background(), github, []registryResolver{npm}, purls, licenses, nil, nil)
	if !errors.Is(err, gh.ErrRateLimited) {
		t.Fatalf("err = %v, want ErrRateLimited", err)
	}
	if sources != nil || counts != nil {
		t.Errorf("sources/counts = %v/%v, want nil on abort", sources, counts)
	}
	if registryCalls != 0 {
		t.Errorf("registry resolvers ran %d lookups after the GitHub abort, want 0", registryCalls)
	}
	if licenses[1] != "NOASSERTION" {
		t.Errorf("license[1] = %q, want untouched NOASSERTION", licenses[1])
	}

	// The job loop recognises the deferral through deferError.
	var d *deferError
	wrapped := &deferError{until: time.Now().Add(time.Hour), cause: err}
	if !errors.As(error(wrapped), &d) || !errors.Is(wrapped, gh.ErrRateLimited) {
		t.Error("deferError must unwrap to ErrRateLimited")
	}
}

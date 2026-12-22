package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clearlydefined"
	gh "github.com/seebom-labs/bomhort/backend/internal/github"
	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/internal/npm"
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
	resolvers := []registryResolver{depsdev, {"plain", plainResolver{}}, pypi}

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
		{"registry beats deps.dev", "pkg:pypi/a@1", false, license.ReasonNotPublished},
		{"empty reason does not override", "pkg:pypi/b@1", false, license.ReasonNoLicenseUpstream},
		{"covered but nobody explains", "pkg:cargo/c@1", false, license.ReasonUnresolved},
		{"covered, no resolver at all", "pkg:nuget/D@1", false, license.ReasonUnresolved},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := unresolvedReason(resolvers, tt.purl, tt.isRoot); got != tt.want {
				t.Errorf("unresolvedReason(%q, root=%v) = %q, want %q", tt.purl, tt.isRoot, got, tt.want)
			}
		})
	}
}

// TestUnresolvedReasonAuthority pins that the reason for an unresolved
// package comes from the most authoritative resolver that has one, not from
// the last one in the chain: npm, deps.dev and ClearlyDefined all cover npm
// purls, and ClearlyDefined answers every versioned purl, published or not.
func TestUnresolvedReasonAuthority(t *testing.T) {
	npmReg := registryResolver{"npm", &fakeRegistry{prefixes: []string{"pkg:npm/"}, known: map[string]outcome{
		"pkg:npm/internal-ui@1.0.0": {reason: license.ReasonNotPublished},
		"pkg:npm/fresh@2.0.0":       {reason: license.ReasonNoLicenseUpstream},
	}}}
	depsdev := registryResolver{"depsdev", &fakeRegistry{prefixes: []string{"pkg:npm/", "pkg:pypi/", "pkg:cargo/"}, known: map[string]outcome{
		"pkg:npm/internal-ui@1.0.0": {reason: license.ReasonNotPublished},
		"pkg:npm/fresh@2.0.0":       {reason: license.ReasonNotPublished}, // not indexed yet
		"pkg:pypi/legacy@0.1":       {reason: license.ReasonNoLicenseUpstream},
	}}}
	pypiReg := registryResolver{"pypi", &fakeRegistry{prefixes: []string{"pkg:pypi/"}, known: map[string]outcome{
		"pkg:pypi/legacy@0.1": {}, // transport error: no reason
	}}}
	cd := registryResolver{license.SourceClearlyDefined, &fakeRegistry{covers: coveredByClearlyDefined, known: map[string]outcome{
		"pkg:npm/internal-ui@1.0.0": {reason: license.ReasonNoLicenseUpstream},
		"pkg:npm/fresh@2.0.0":       {reason: license.ReasonNotHarvested},
		"pkg:pypi/legacy@0.1":       {reason: license.ReasonNotHarvested},
		"pkg:cargo/flaky@1.0.0":     {reason: license.ReasonNotHarvested},
	}}}

	tests := []struct {
		name string
		purl string
		want string
	}{
		{"registry not-published beats ClearlyDefined", "pkg:npm/internal-ui@1.0.0", license.ReasonNotPublished},
		{"registry beats deps.dev and ClearlyDefined", "pkg:npm/fresh@2.0.0", license.ReasonNoLicenseUpstream},
		{"deps.dev beats ClearlyDefined", "pkg:pypi/legacy@0.1", license.ReasonNoLicenseUpstream},
		{"ClearlyDefined explains what nobody else could", "pkg:cargo/flaky@1.0.0", license.ReasonNotHarvested},
		{"nobody explains", "pkg:cargo/unknown@1.0.0", license.ReasonUnresolved},
	}
	chains := map[string][]registryResolver{
		"production order": {npmReg, depsdev, pypiReg, cd},
		"reversed order":   {cd, pypiReg, depsdev, npmReg},
	}
	for chainName, chain := range chains {
		for _, tt := range tests {
			t.Run(chainName+"/"+tt.name, func(t *testing.T) {
				if got := unresolvedReason(chain, tt.purl, false); got != tt.want {
					t.Errorf("unresolvedReason(%q) = %q, want %q", tt.purl, got, tt.want)
				}
			})
		}
	}
}

// TestResolvePackageLicenses_ClearlyDefinedKeepsNotPublished runs the real npm
// and ClearlyDefined resolvers against local servers. npm does not know the
// package; ClearlyDefined returns a definition without a license, as it does
// for packages it never harvested. npm's definite answer must be recorded.
func TestResolvePackageLicenses_ClearlyDefinedKeepsNotPublished(t *testing.T) {
	npmSrv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(npmSrv.Close)
	cdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/definitions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"npm/npmjs/-/internal-ui/1.0.0":{"licensed":{"declared":""}}}`)
	}))
	t.Cleanup(cdSrv.Close)

	cd := clearlydefined.NewResolverWithRegistry(cdSrv.URL)
	resolvers := []registryResolver{
		{"npm", npm.NewResolverWithRegistry(npmSrv.URL)},
		{license.SourceClearlyDefined, cd},
	}
	purls := []string{"pkg:npm/internal-ui@1.0.0"}
	licenses := []string{"NOASSERTION"}

	sources, _, err := resolvePackageLicenses(context.Background(), nil, resolvers, purls, licenses, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sources[0] != license.ReasonNotPublished {
		t.Errorf("source = %q, want %q", sources[0], license.ReasonNotPublished)
	}
	// ClearlyDefined keeps its own answer in its cache; only the precedence
	// between resolvers decides what is recorded for the package.
	wantCache := license.NegativeCacheValue(license.ReasonNoLicenseUpstream)
	if got := cd.CacheEntries()["npm/npmjs/-/internal-ui/1.0.0"]; got != wantCache {
		t.Errorf("ClearlyDefined cache = %q, want %q", got, wantCache)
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

func TestResolvePackageLicenses_SkipsFirstPartyPURLsBeforeExternalResolvers(t *testing.T) {
	purls := []string{
		"pkg:npm/%40acme/web@0.0.0-use.local",
		"pkg:maven/${project.groupId}/core@1.0",
		"pkg:maven/%24%7Bproject.parent.groupId%7D/lib@1.0",
		"pkg:npm/public-dep@1.0.0",
	}
	githubCalls := 0
	github := func(_ context.Context, purl string) (string, error) {
		githubCalls++
		return "", nil
	}
	npm := &fakeResolver{prefix: "pkg:npm/", known: map[string]string{
		purls[0]: "MIT",
		purls[3]: "MIT",
	}}
	cd := &fakeBatchResolver{known: map[string]string{
		purls[0]: "MIT",
		purls[1]: "Apache-2.0",
		purls[2]: "Apache-2.0",
		purls[3]: "MIT",
	}}
	licenses := []string{"NOASSERTION", "NOASSERTION", "NOASSERTION", "NOASSERTION"}

	sources, counts, err := resolvePackageLicenses(
		context.Background(),
		github,
		[]registryResolver{{"npm", npm}, {"clearlydefined", cd}},
		purls,
		licenses,
		nil,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	// Only the public package (index 3) may reach GitHub and npm.
	if githubCalls != 1 {
		t.Errorf("GitHub calls = %d, want 1 (only public package)", githubCalls)
	}
	if npm.calls != 1 {
		t.Errorf("npm calls = %d, want 1 (only public package)", npm.calls)
	}
	if len(cd.seen) != 0 {
		t.Errorf("batch resolver saw %v, want none (public package already resolved, first-party skipped)", cd.seen)
	}
	for i := 0; i < 3; i++ {
		if licenses[i] != "NOASSERTION" {
			t.Errorf("first-party package %d license = %q, want NOASSERTION", i, licenses[i])
		}
		if sources[i] != license.ReasonFirstParty {
			t.Errorf("first-party package %d source = %q, want %q", i, sources[i], license.ReasonFirstParty)
		}
	}
	if licenses[3] != "MIT" || sources[3] != "npm" || counts["npm"] != 1 {
		t.Errorf("public package got license=%q source=%q counts=%v, want MIT/npm/1", licenses[3], sources[3], counts)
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

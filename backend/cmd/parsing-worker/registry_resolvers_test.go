package main

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/license"
)

// fakeResolver resolves purls with a given prefix from a static map.
type fakeResolver struct {
	prefix string
	known  map[string]string
	calls  int
	cache  map[string]string
}

func (f *fakeResolver) Resolve(_ context.Context, purl string) string {
	if !strings.HasPrefix(purl, f.prefix) {
		return ""
	}
	f.calls++
	return f.known[purl]
}

func (f *fakeResolver) PreloadCache(entries map[string]string) {
	if f.cache == nil {
		f.cache = map[string]string{}
	}
	for k, v := range entries {
		f.cache[k] = v
	}
}

func (f *fakeResolver) CacheEntries() map[string]string { return f.cache }

type fakeBatchResolver struct {
	known map[string]string
	seen  []string
	cache map[string]string
}

func (f *fakeBatchResolver) Resolve(_ context.Context, purl string) string {
	return f.known[purl]
}

func (f *fakeBatchResolver) ResolveBatch(_ context.Context, purls []string) map[string]string {
	f.seen = append(f.seen, purls...)
	out := make(map[string]string, len(purls))
	for _, purl := range purls {
		out[purl] = f.known[purl]
	}
	return out
}

func (f *fakeBatchResolver) PreloadCache(entries map[string]string) {
	if f.cache == nil {
		f.cache = map[string]string{}
	}
	for k, v := range entries {
		f.cache[k] = v
	}
}

func (f *fakeBatchResolver) CacheEntries() map[string]string { return f.cache }

type fakeStore struct {
	inserted map[string]map[string]string
}

func (s *fakeStore) InsertRegistryLicenseCache(_ context.Context, registry string, entries map[string]string) error {
	if s.inserted == nil {
		s.inserted = map[string]map[string]string{}
	}
	s.inserted[registry] = entries
	return nil
}

func TestApplyRegistryResolvers(t *testing.T) {
	npm := &fakeResolver{prefix: "pkg:npm/", known: map[string]string{
		"pkg:npm/a@1": "MIT",
		"pkg:npm/b@1": "", // registry knows nothing
	}}
	nuget := &fakeResolver{prefix: "pkg:nuget/", known: map[string]string{
		"pkg:nuget/C@1": "Apache-2.0",
	}}
	resolvers := []registryResolver{{"npm", npm}, {"nuget", nuget}}

	purls := []string{"pkg:npm/a@1", "pkg:npm/b@1", "pkg:nuget/C@1", "pkg:golang/x@1", "", "pkg:nuget/D@1"}
	licenses := []string{"NOASSERTION", "", "NONE", "NOASSERTION", "NOASSERTION", "BSD-3-Clause"}

	sources := make([]string, len(licenses))
	counts := applyRegistryResolvers(context.Background(), resolvers, purls, licenses, sources, nil)

	want := []string{"MIT", "", "Apache-2.0", "NOASSERTION", "NOASSERTION", "BSD-3-Clause"}
	if !reflect.DeepEqual(licenses, want) {
		t.Errorf("licenses = %v, want %v", licenses, want)
	}
	wantSources := []string{"npm", "", "nuget", "", "", ""}
	if !reflect.DeepEqual(sources, wantSources) {
		t.Errorf("sources = %v, want %v", sources, wantSources)
	}
	if counts["npm"] != 1 || counts["nuget"] != 1 {
		t.Errorf("counts = %v, want npm=1 nuget=1", counts)
	}
	// Known licenses (index 5) must never be offered to a resolver.
	if nuget.calls != 1 {
		t.Errorf("nuget resolver called %d times, want 1 (only the unknown nuget purl)", nuget.calls)
	}
}

func TestApplyRegistryResolvers_BatchResolverRunsAfterNPMForStillUnknownLicenses(t *testing.T) {
	npm := &fakeResolver{prefix: "pkg:npm/", known: map[string]string{
		"pkg:npm/a@1": "MIT",
		"pkg:npm/b@1": "",
	}}
	depsdev := &fakeBatchResolver{known: map[string]string{
		"pkg:npm/b@1":      "ISC",
		"pkg:maven/g/a@1":  "Apache-2.0",
		"pkg:cargo/skip@1": "BSD-3-Clause",
	}}
	resolvers := []registryResolver{{"npm", npm}, {"depsdev", depsdev}}

	purls := []string{"pkg:npm/a@1", "pkg:npm/b@1", "pkg:maven/g/a@1", "pkg:cargo/skip@1"}
	licenses := []string{"NOASSERTION", "", "NONE", "MIT"}

	counts := applyRegistryResolvers(context.Background(), resolvers, purls, licenses, nil, nil)

	wantLicenses := []string{"MIT", "ISC", "Apache-2.0", "MIT"}
	if !reflect.DeepEqual(licenses, wantLicenses) {
		t.Errorf("licenses = %v, want %v", licenses, wantLicenses)
	}
	wantSeen := []string{"pkg:npm/b@1", "pkg:maven/g/a@1"}
	if !reflect.DeepEqual(depsdev.seen, wantSeen) {
		t.Errorf("deps.dev saw %v, want only still-unknown purls %v", depsdev.seen, wantSeen)
	}
	if counts["npm"] != 1 || counts["depsdev"] != 2 {
		t.Errorf("counts = %v, want npm=1 depsdev=2", counts)
	}
}

func TestApplyRegistryResolvers_LicensesShorterThanPURLs(t *testing.T) {
	r := &fakeResolver{prefix: "pkg:npm/", known: map[string]string{"pkg:npm/a@1": "MIT"}}
	purls := []string{"pkg:npm/a@1", "pkg:npm/b@1"}
	licenses := []string{"NOASSERTION"}
	applyRegistryResolvers(context.Background(), []registryResolver{{"npm", r}}, purls, licenses, []string{""}, nil)
	if licenses[0] != "MIT" || len(licenses) != 1 {
		t.Errorf("got %v", licenses)
	}
}

func TestPersistRegistryCaches(t *testing.T) {
	r := &fakeResolver{prefix: "pkg:npm/"}
	r.PreloadCache(map[string]string{"a@1": "MIT", "b@1": "!not-published"})
	empty := &fakeResolver{prefix: "pkg:nuget/"}
	store := &fakeStore{}

	persistRegistryCaches(context.Background(), store, []registryResolver{{"npm", r}, {"nuget", empty}})

	if got := store.inserted["npm"]; !reflect.DeepEqual(got, map[string]string{"a@1": "MIT", "b@1": "!not-published"}) {
		t.Errorf("npm cache (with negative reasons) not persisted: %v", store.inserted)
	}
	if _, ok := store.inserted["nuget"]; ok {
		t.Errorf("empty cache must not be persisted: %v", store.inserted)
	}
	// Must not panic without a persistence backend.
	persistRegistryCaches(context.Background(), nil, []registryResolver{{"npm", r}})
}

func TestApplyRegistryResolvers_NegativeCacheNotTreatedAsLicense(t *testing.T) {
	// A batch resolver returning no definition (empty string in result map,
	// retaining '!not-harvested' in its cache for Explain).
	cd := &fakeBatchResolver{
		known: map[string]string{
			"pkg:npm/unharvested@1.0.0": "", // Not resolved
		},
		cache: map[string]string{
			"npm/npmjs/-/unharvested/1.0.0": "!not-harvested",
		},
	}
	resolvers := []registryResolver{{"clearlydefined", cd}}

	purls := []string{"pkg:npm/unharvested@1.0.0"}
	licenses := []string{"NOASSERTION"}
	sources := []string{""}

	counts := applyRegistryResolvers(context.Background(), resolvers, purls, licenses, sources, nil)

	// License must remain NOASSERTION, never rewritten to '!not-harvested' (#530).
	if licenses[0] != "NOASSERTION" {
		t.Errorf("licenses[0] = %q, want NOASSERTION", licenses[0])
	}
	if sources[0] != "" {
		t.Errorf("sources[0] = %q, want empty (not clearlydefined)", sources[0])
	}
	if counts["clearlydefined"] != 0 {
		t.Errorf("counts[clearlydefined] = %d, want 0", counts["clearlydefined"])
	}
}

type fakePrivateFilterResolver struct {
	fakeBatchResolver
	privatePrefixes []string
	checkedDiscs    []string
}

func (f *fakePrivateFilterResolver) IsPrivate(purl string) bool {
	for _, p := range f.privatePrefixes {
		if strings.HasPrefix(purl, p) {
			return true
		}
	}
	return false
}

func (f *fakePrivateFilterResolver) CheckDiscrepanciesBatch(_ context.Context, purls, _ []string) []string {
	f.checkedDiscs = append(f.checkedDiscs, purls...)
	return make([]string, len(purls))
}

func TestDetectLicenseDiscrepancies_ExcludesPrivatePackages(t *testing.T) {
	cd := &fakePrivateFilterResolver{
		privatePrefixes: []string{"pkg:npm/%40acme-private/", "pkg:maven/com.acme.private/"},
	}
	resolvers := []registryResolver{{"clearlydefined", cd}}

	purls := []string{
		"pkg:npm/%40acme-private/billing@1.0.0",
		"pkg:maven/com.acme.private/billing@1.0.0",
		"pkg:npm/public-lib@2.0.0",
	}
	licenses := []string{"MIT", "Apache-2.0", "MIT"}

	_ = detectLicenseDiscrepancies(context.Background(), resolvers, purls, licenses)

	// Only public-lib should have been passed to CheckDiscrepanciesBatch;
	// private packages must be blanked out to prevent leaking (#530).
	wantPURLs := []string{"", "", "pkg:npm/public-lib@2.0.0"}
	if !reflect.DeepEqual(cd.checkedDiscs, wantPURLs) {
		t.Errorf("CheckDiscrepanciesBatch received %v, want %v", cd.checkedDiscs, wantPURLs)
	}
}

// TestReasonRankOfBuiltResolvers pins where every resolver of the production
// chain stands when resolvers disagree on why a package stayed unresolved. A
// new resolver must be placed here on purpose: one that aggregates or mirrors
// other registries must not outrank the registries it copies.
func TestReasonRankOfBuiltResolvers(t *testing.T) {
	want := map[string]int{
		"npm":                        reasonFromRegistry,
		"nuget":                      reasonFromRegistry,
		"depsdev":                    reasonFromMirror,
		"packagist":                  reasonFromRegistry,
		"pypi":                       reasonFromRegistry,
		license.SourceClearlyDefined: reasonFromAggregator,
	}
	built := buildRegistryResolvers(&config.Config{}, nil)
	if len(built) != len(want) {
		t.Fatalf("chain has %d resolvers, this test ranks %d: rank the new one", len(built), len(want))
	}
	for _, rr := range built {
		rank, ok := want[rr.name]
		if !ok {
			t.Errorf("resolver %q has no expected rank: rank it", rr.name)
			continue
		}
		if got := rr.reasonRank(); got != rank {
			t.Errorf("%s.reasonRank() = %d, want %d", rr.name, got, rank)
		}
	}
}

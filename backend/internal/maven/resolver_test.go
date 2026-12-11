package maven

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/license"
)

func TestExtractMavenPackage(t *testing.T) {
	tests := []struct {
		purl, group, artifact, version string
		ok                             bool
	}{
		{"pkg:maven/org.apache.commons/commons-pool2@2.13.1", "org.apache.commons", "commons-pool2", "2.13.1", true},
		{"pkg:maven/org.example/app-parent@1.0.0", "org.example", "app-parent", "1.0.0", true},
		{"pkg:maven/org.example/app@1.0.0?classifier=sources", "org.example", "app", "1.0.0", true},
		{"pkg:maven/org.example/app", "org.example", "app", "", true},
		{"pkg:maven/org.example/app@..", "", "", "", false},
		{"pkg:maven/org.example/app@../evil", "", "", "", false},
		{"pkg:maven/org.example/app@${project.version}", "", "", "", false},
		{"pkg:maven/org..example/app@1.0", "", "", "", false},
		{"pkg:maven/org.example/@1.0", "", "", "", false},
		{"pkg:maven/org.example", "", "", "", false},
		{"pkg:pypi/requests@2.31.0", "", "", "", false},
	}
	for _, tc := range tests {
		group, artifact, version, ok := ExtractMavenPackage(tc.purl)
		if group != tc.group || artifact != tc.artifact || version != tc.version || ok != tc.ok {
			t.Errorf("ExtractMavenPackage(%q) = (%q, %q, %q, %v), want (%q, %q, %q, %v)",
				tc.purl, group, artifact, version, ok, tc.group, tc.artifact, tc.version, tc.ok)
		}
	}
}

// pomServer serves fixture POMs by path and counts requests per path.
type pomServer struct {
	mu       sync.Mutex
	poms     map[string]string
	statuses map[string]int
	requests map[string]int
	srv      *httptest.Server
}

func newPOMServer(t *testing.T, poms map[string]string) *pomServer {
	t.Helper()
	s := &pomServer{poms: poms, statuses: map[string]int{}, requests: map[string]int{}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests[r.URL.Path]++
		status := s.statuses[r.URL.Path]
		body, ok := s.poms[r.URL.Path]
		s.mu.Unlock()
		if status != 0 {
			http.Error(w, "fixture status", status)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *pomServer) resolver() *Resolver { return NewResolverWithBaseURL(s.srv.URL) }

func (s *pomServer) calls(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests[path]
}

const childNoLicense = `<?xml version="1.0"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.example</groupId>
    <artifactId>parent</artifactId>
    <version>2.0.0</version>
  </parent>
  <artifactId>child</artifactId>
</project>`

const parentApache = `<?xml version="1.0"?>
<project>
  <groupId>org.example</groupId>
  <artifactId>parent</artifactId>
  <version>2.0.0</version>
  <licenses>
    <license><name>Apache License, Version 2.0</name><url>https://www.apache.org/licenses/LICENSE-2.0</url></license>
  </licenses>
</project>`

func TestResolveWalksParentChain(t *testing.T) {
	srv := newPOMServer(t, map[string]string{
		"/org/example/child/1.0.0/child-1.0.0.pom":   childNoLicense,
		"/org/example/parent/2.0.0/parent-2.0.0.pom": parentApache,
	})

	got := srv.resolver().Resolve(context.Background(), "pkg:maven/org.example/child@1.0.0")
	if got != "Apache-2.0" {
		t.Fatalf("Resolve = %q, want Apache-2.0", got)
	}
}

func TestResolvePrefersOwnLicense(t *testing.T) {
	srv := newPOMServer(t, map[string]string{
		"/org/example/child/1.0.0/child-1.0.0.pom": `<?xml version="1.0"?>
<project>
  <parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>2.0.0</version></parent>
  <artifactId>child</artifactId>
  <licenses><license><name>MIT License</name></license></licenses>
</project>`,
		"/org/example/parent/2.0.0/parent-2.0.0.pom": parentApache,
	})

	if got := srv.resolver().Resolve(context.Background(), "pkg:maven/org.example/child@1.0.0"); got != "MIT" {
		t.Fatalf("Resolve = %q, want MIT (own license wins over the parent)", got)
	}
	if n := srv.calls("/org/example/parent/2.0.0/parent-2.0.0.pom"); n != 0 {
		t.Fatalf("parent fetched %d times although the child declares a license", n)
	}
}

func TestResolveInterpolatesProperties(t *testing.T) {
	srv := newPOMServer(t, map[string]string{
		"/org/example/child/1.0.0/child-1.0.0.pom": `<?xml version="1.0"?>
<project>
  <parent><groupId>org.example</groupId><artifactId>base</artifactId><version>${revision}</version></parent>
  <artifactId>child</artifactId>
  <properties><revision>3.1.4</revision></properties>
</project>`,
		"/org/example/base/3.1.4/base-3.1.4.pom": `<?xml version="1.0"?>
<project>
  <groupId>org.example</groupId>
  <artifactId>base</artifactId>
  <version>${project.parent.version}</version>
  <licenses><license><name>${license.name}</name></license></licenses>
  <properties><license.name>Eclipse Public License 2.0</license.name></properties>
</project>`,
	})

	if got := srv.resolver().Resolve(context.Background(), "pkg:maven/org.example/child@1.0.0"); got != "EPL-2.0" {
		t.Fatalf("Resolve = %q, want EPL-2.0", got)
	}
}

func TestResolveMultipleLicensesAreAlternatives(t *testing.T) {
	srv := newPOMServer(t, map[string]string{
		"/org/example/dual/1.0/dual-1.0.pom": `<?xml version="1.0"?>
<project>
  <artifactId>dual</artifactId>
  <licenses>
    <license><name>Common Development and Distribution License 1.0</name></license>
    <license><name>GNU General Public License v2.0</name></license>
  </licenses>
</project>`,
	})

	got := srv.resolver().Resolve(context.Background(), "pkg:maven/org.example/dual@1.0")
	if !strings.Contains(got, " OR ") {
		t.Fatalf("Resolve = %q, want an OR expression for alternative licenses", got)
	}
}

func TestResolveMissingArtifactIsNotPublished(t *testing.T) {
	srv := newPOMServer(t, nil)
	r := srv.resolver()

	if got := r.Resolve(context.Background(), "pkg:maven/org.example/missing@1.0"); got != "" {
		t.Fatalf("Resolve = %q, want empty", got)
	}
	if handled, reason, _ := r.Explain("pkg:maven/org.example/missing@1.0"); !handled || reason != license.ReasonNotPublished {
		t.Fatalf("Explain = (%v, %q), want (true, %q)", handled, reason, license.ReasonNotPublished)
	}
}

func TestResolveParentNotFoundHasNoDefiniteAnswer(t *testing.T) {
	srv := newPOMServer(t, map[string]string{
		"/org/example/child/1.0.0/child-1.0.0.pom": childNoLicense,
	})
	r := srv.resolver()

	if got := r.Resolve(context.Background(), "pkg:maven/org.example/child@1.0.0"); got != "" {
		t.Fatalf("Resolve = %q, want empty", got)
	}
	if _, reason, _ := r.Explain("pkg:maven/org.example/child@1.0.0"); reason != "" {
		t.Fatalf("Explain reason = %q, want no negative cache for a missing parent", reason)
	}
}

func TestResolveCycleHasNoDefiniteAnswer(t *testing.T) {
	srv := newPOMServer(t, map[string]string{
		"/org/example/a/1.0/a-1.0.pom": `<project><parent><groupId>org.example</groupId><artifactId>b</artifactId><version>1.0</version></parent><artifactId>a</artifactId></project>`,
		"/org/example/b/1.0/b-1.0.pom": `<project><parent><groupId>org.example</groupId><artifactId>a</artifactId><version>1.0</version></parent><artifactId>b</artifactId></project>`,
	})
	r := srv.resolver()

	if got := r.Resolve(context.Background(), "pkg:maven/org.example/a@1.0"); got != "" {
		t.Fatalf("Resolve = %q, want empty", got)
	}
	if _, reason, _ := r.Explain("pkg:maven/org.example/a@1.0"); reason != "" {
		t.Fatalf("Explain reason = %q, want no negative cache for a cycle", reason)
	}
}

func TestResolveMalformedPOMHasNoDefiniteAnswer(t *testing.T) {
	srv := newPOMServer(t, map[string]string{
		"/org/example/broken/1.0/broken-1.0.pom": `<project><licenses>`,
	})
	r := srv.resolver()

	if got := r.Resolve(context.Background(), "pkg:maven/org.example/broken@1.0"); got != "" {
		t.Fatalf("Resolve = %q, want empty", got)
	}
	if _, reason, _ := r.Explain("pkg:maven/org.example/broken@1.0"); reason != "" {
		t.Fatalf("Explain reason = %q, want no negative cache for malformed XML", reason)
	}
}

func TestResolveDecodesLatin1POM(t *testing.T) {
	// Older POMs declare ISO-8859-1; Go's XML decoder needs a CharsetReader.
	pom := "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n" +
		"<project><artifactId>legacy</artifactId><!-- " + string([]byte{0xE9}) + " -->" +
		"<licenses><license><name>Apache License, Version 2.0</name></license></licenses></project>"
	srv := newPOMServer(t, map[string]string{
		"/org/example/legacy/1.0/legacy-1.0.pom": pom,
	})

	if got := srv.resolver().Resolve(context.Background(), "pkg:maven/org.example/legacy@1.0"); got != "Apache-2.0" {
		t.Fatalf("Resolve = %q, want Apache-2.0", got)
	}
}

func TestResolveCachesTheAnswer(t *testing.T) {
	srv := newPOMServer(t, map[string]string{
		"/org/example/child/1.0.0/child-1.0.0.pom":   childNoLicense,
		"/org/example/parent/2.0.0/parent-2.0.0.pom": parentApache,
	})
	r := srv.resolver()
	for i := 0; i < 3; i++ {
		if got := r.Resolve(context.Background(), "pkg:maven/org.example/child@1.0.0"); got != "Apache-2.0" {
			t.Fatalf("call %d: Resolve = %q", i, got)
		}
	}
	if n := srv.calls("/org/example/child/1.0.0/child-1.0.0.pom"); n != 1 {
		t.Fatalf("child POM fetched %d times, want 1 (cached)", n)
	}
}

func TestResolveWithoutVersionDoesNotFetch(t *testing.T) {
	srv := newPOMServer(t, nil)
	r := srv.resolver()

	if got := r.Resolve(context.Background(), "pkg:maven/org.example/child"); got != "" {
		t.Fatalf("Resolve = %q, want empty", got)
	}
	if handled, _, _ := r.Explain("pkg:maven/org.example/child"); !handled {
		t.Fatal("Explain should handle a versionless Maven purl")
	}
	if handled, _, _ := r.Explain("pkg:npm/child@1.0"); handled {
		t.Fatal("Explain should not handle another ecosystem")
	}
	if n := len(srv.requests); n != 0 {
		t.Fatalf("%d requests for a versionless purl, want 0", n)
	}
}

func TestInterpolateStopsOnCycle(t *testing.T) {
	got := interpolate("${a}", map[string]string{"a": "${b}", "b": "${a}"})
	if !strings.Contains(got, "${") {
		t.Fatalf("interpolate = %q, want the unresolved reference kept", got)
	}
}

func TestParentCoordinatesRejectUnresolvedPlaceholders(t *testing.T) {
	p := &pom{Parent: pomParent{GroupID: "org.example", ArtifactID: "parent", Version: "${missing}"}}
	if got := p.parentCoordinates(map[string]string{}); got != nil {
		t.Fatalf("parentCoordinates = %v, want nil for an unresolved version", got)
	}
}

func TestCacheEntriesRoundTrip(t *testing.T) {
	r := NewResolverWithBaseURL("http://example.invalid")
	r.StoreResult(cacheKey("g", "a", "1"), "", license.ReasonNotPublished)
	entries := r.CacheEntries()
	if len(entries) != 1 {
		t.Fatalf("CacheEntries = %v", entries)
	}
	other := NewResolverWithBaseURL("http://example.invalid")
	other.PreloadCache(entries)
	if _, reason, _ := other.Explain("pkg:maven/g/a@1"); reason != license.ReasonNotPublished {
		t.Fatalf("preloaded reason = %q", reason)
	}
}

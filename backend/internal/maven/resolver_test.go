package maven

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/license"
)

func TestExtractMavenPackage(t *testing.T) {
	cases := []struct {
		purl     string
		g, a, v  string
		wantOkay bool
	}{
		{"pkg:maven/org.apache.commons/commons-pool2@2.13.1", "org.apache.commons", "commons-pool2", "2.13.1", true},
		{"pkg:maven/org.apache.commons/commons-lang3@3.14.0?type=jar", "org.apache.commons", "commons-lang3", "3.14.0", true},
		{"pkg:maven/org.apache.commons/commons-lang3", "", "", "", false},
		{"pkg:maven/org.apache.commons/commons-lang3@unknown", "", "", "", false},
		{"pkg:maven/../evil/pkg@1.0.0", "", "", "", false},
		{"pkg:npm/lodash@4.17.21", "", "", "", false},
	}
	for _, tc := range cases {
		g, a, v, ok := ExtractMavenPackage(tc.purl)
		if ok != tc.wantOkay || g != tc.g || a != tc.a || v != tc.v {
			t.Errorf("ExtractMavenPackage(%q) = (%q, %q, %q, %v), want (%q, %q, %q, %v)",
				tc.purl, g, a, v, ok, tc.g, tc.a, tc.v, tc.wantOkay)
		}
	}
}

func newTestRepo(t *testing.T, files map[string]string) (*httptest.Server, *int) {
	t.Helper()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestResolve_ParentChainAndCaching(t *testing.T) {
	srv, hits := newTestRepo(t, map[string]string{
		"/org/apache/commons/commons-pool2/2.13.1/commons-pool2-2.13.1.pom": `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>org.apache.commons</groupId>
    <artifactId>commons-parent</artifactId>
    <version>93</version>
  </parent>
  <artifactId>commons-pool2</artifactId>
  <version>2.13.1</version>
</project>`,
		"/org/apache/commons/commons-parent/93/commons-parent-93.pom": `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>org.apache</groupId>
    <artifactId>apache</artifactId>
    <version>35</version>
  </parent>
  <artifactId>commons-parent</artifactId>
</project>`,
		"/org/apache/apache/35/apache-35.pom": `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <groupId>org.apache</groupId>
  <artifactId>apache</artifactId>
  <version>35</version>
  <licenses>
    <license><name>Apache-2.0</name></license>
  </licenses>
</project>`,
	})

	r := NewResolverWithBaseURL(srv.URL)
	purl := "pkg:maven/org.apache.commons/commons-pool2@2.13.1"

	if got := r.Resolve(context.Background(), purl); got != "Apache-2.0" {
		t.Fatalf("Resolve() = %q, want Apache-2.0", got)
	}
	if *hits != 3 {
		t.Errorf("expected 3 POM fetches, got %d", *hits)
	}
	// Second call is served from cache without hitting the server.
	if got := r.Resolve(context.Background(), purl); got != "Apache-2.0" {
		t.Fatalf("cached Resolve() = %q, want Apache-2.0", got)
	}
	if *hits != 3 {
		t.Errorf("cached Resolve() should not refetch, hits=%d", *hits)
	}
	if entries := r.CacheEntries(); entries["org.apache.commons:commons-pool2@2.13.1"] != "Apache-2.0" {
		t.Errorf("CacheEntries() = %v", entries)
	}
}

func TestResolve_OwnLicenseWinsAndORJoinAndInterpolation(t *testing.T) {
	srv, _ := newTestRepo(t, map[string]string{
		"/com/example/child/1.0/child-1.0.pom": `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>1.0</version>
  </parent>
  <properties>
    <custom.lic>The MIT License</custom.lic>
  </properties>
  <licenses>
    <license><name>${custom.lic}</name></license>
    <license><name>Apache License, Version 2.0</name></license>
  </licenses>
</project>`,
		"/com/example/parent/1.0/parent-1.0.pom": `<project><licenses><license><name>GPL-3.0-only</name></license></licenses></project>`,
	})

	r := NewResolverWithBaseURL(srv.URL)
	got := r.Resolve(context.Background(), "pkg:maven/com.example/child@1.0")
	if got != "MIT OR Apache-2.0" {
		t.Errorf("Resolve() = %q, want %q", got, "MIT OR Apache-2.0")
	}
}

func TestResolve_Latin1POM(t *testing.T) {
	// Include a non-ASCII Latin-1 byte (0xE9 = 'é') inside an ISO-8859-1 POM.
	pom := "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n" +
		"<project><!-- Caf\xe9 --><licenses><license><name>Apache License, Version 2.0</name></license></licenses></project>"
	srv, _ := newTestRepo(t, map[string]string{
		"/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.pom": pom,
	})

	r := NewResolverWithBaseURL(srv.URL)
	if got := r.Resolve(context.Background(), "pkg:maven/org.apache.commons/commons-lang3@3.14.0"); got != "Apache-2.0" {
		t.Errorf("ISO-8859-1 Resolve() = %q, want Apache-2.0", got)
	}
}

func TestResolve_NegativeCachingAndUncachedFailures(t *testing.T) {
	srv, _ := newTestRepo(t, map[string]string{
		// Artifact with no licenses and no parent -> cached as no-license-upstream.
		"/com/example/nolic/1.0/nolic-1.0.pom": `<project><artifactId>nolic</artifactId></project>`,
		// Artifact pointing to missing parent -> NOT cached.
		"/com/example/orphan/1.0/orphan-1.0.pom": `<project><parent><groupId>com.example</groupId><artifactId>gone</artifactId><version>1.0</version></parent></project>`,
		// Cycle A -> B -> A -> NOT cached.
		"/com/example/cyc-a/1.0/cyc-a-1.0.pom": `<project><parent><groupId>com.example</groupId><artifactId>cyc-b</artifactId><version>1.0</version></parent></project>`,
		"/com/example/cyc-b/1.0/cyc-b-1.0.pom": `<project><parent><groupId>com.example</groupId><artifactId>cyc-a</artifactId><version>1.0</version></parent></project>`,
		// Malformed XML -> NOT cached.
		"/com/example/badxml/1.0/badxml-1.0.pom": `<project><unclosed>`,
	})

	r := NewResolverWithBaseURL(srv.URL)
	ctx := context.Background()

	// 404 artifact -> cached as not-published.
	missing := "pkg:maven/com.example/missing@1.0"
	if got := r.Resolve(ctx, missing); got != "" {
		t.Errorf("404 Resolve() = %q, want empty", got)
	}
	if handled, reason, _ := r.Explain(missing); !handled || reason != license.ReasonNotPublished {
		t.Errorf("404 Explain() = (%v, %q), want (true, %q)", handled, reason, license.ReasonNotPublished)
	}

	// Chain with no licenses -> cached as no-license-upstream.
	nolic := "pkg:maven/com.example/nolic@1.0"
	if got := r.Resolve(ctx, nolic); got != "" {
		t.Errorf("nolic Resolve() = %q, want empty", got)
	}
	if handled, reason, _ := r.Explain(nolic); !handled || reason != license.ReasonNoLicenseUpstream {
		t.Errorf("nolic Explain() = (%v, %q), want (true, %q)", handled, reason, license.ReasonNoLicenseUpstream)
	}

	// Missing parent, cycle, and malformed XML must NOT be cached.
	for _, purl := range []string{
		"pkg:maven/com.example/orphan@1.0",
		"pkg:maven/com.example/cyc-a@1.0",
		"pkg:maven/com.example/badxml@1.0",
	} {
		if got := r.Resolve(ctx, purl); got != "" {
			t.Errorf("%s Resolve() = %q, want empty", purl, got)
		}
		if _, reason, _ := r.Explain(purl); reason != "" {
			t.Errorf("%s should not be cached, got reason %q", purl, reason)
		}
	}
	if entries := r.CacheEntries(); len(entries) != 2 {
		t.Errorf("CacheEntries() has %d entries (%v), want 2 (only 404 and no-license-upstream)", len(entries), entries)
	}
}

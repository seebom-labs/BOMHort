package sbom

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
)

// A Syft image SBOM has no dependencies entry for metadata.component; its
// packages still get a scope from the library graph (#776).
func TestParse_SyftCycloneDXImageDepths(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "syft_alpine_cdx_1_6.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	res, err := Parse(f, "syft_alpine_cdx_1_6.cdx.json", "hash")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"apk-tools":     depgraph.ScopeDirect,
		"alpine-keys":   depgraph.ScopeDirect,
		"musl":          depgraph.ScopeTransitive,
		"libcrypto3":    depgraph.ScopeTransitive,
		"busybox-binsh": depgraph.ScopeTransitive,
	}
	p := res.Packages
	for i, name := range p.PackageNames {
		if strings.HasPrefix(name, "/") {
			continue // file components, handled by #662
		}
		scope := depgraph.ScopeOf(p.PackageDepths, i)
		if scope == depgraph.ScopeUnknown {
			t.Errorf("%s: scope unknown", name)
		}
		if w, ok := want[name]; ok && scope != w {
			t.Errorf("%s: scope %s, want %s", name, scope, w)
		}
	}
}

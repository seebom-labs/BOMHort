package advisory

import (
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

func TestNotEvaluatedReason(t *testing.T) {
	feeds := []Source{{Name: "acme", Prefixes: []string{"pkg:apk/acme", "pkg:generic/acme/"}}}
	prefixes := EvaluablePrefixes(feeds)

	tests := []struct {
		purl string
		want string
	}{
		// PURLs from real scanner output (testdata of internal/sbom, #720).
		{"pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1?arch=amd64&distro=debian-12.15&upstream=zlib", ""},
		{"pkg:rpm/redhat/openssl-libs@3.5.9-1.el9_9?arch=x86_64&distro=redhat-9.9&epoch=1", ""},
		{"pkg:golang/stdlib@v1.24.1", ""},
		{"pkg:apk/alpine/busybox@1.36.1-r31?arch=x86_64&distro=3.20.10", ""},
		{"pkg:npm/lodash@4.17.20", ""},
		{"PKG:NPM/Lodash@4.17.20", ""},
		// syft on postgres:16-alpine: the server itself.
		{"pkg:generic/postgresql@16.16", NotEvaluatedGenericPURL},
		{"", NotEvaluatedNoPURL},
		{"   ", NotEvaluatedNoPURL},
		// The OSV client queries these by ecosystem name (#645), because
		// osv.dev returns nothing for syft's PURL namespaces.
		{"pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?distro=rocky-9.4", ""},
		{"pkg:rpm/rhel/openssl-libs@3.0.7-27.el9?distro=rhel-9.4", ""},
		{"pkg:rpm/centos/openssl-libs@3.0.7-27.el9?distro=centos-9", ""},
		// osv.dev returns nothing for these, even for vulnerable versions.
		{"pkg:deb/kali/openssl@3.0.0", NotEvaluatedNoEcosystem},
		{"pkg:github/tj-actions/changed-files@v35", NotEvaluatedNoEcosystem},
		{"pkg:conan/openssl@1.0.0", NotEvaluatedNoEcosystem},
		{"pkg:oci/whoami@sha256:4f90b33d?arch=amd64", NotEvaluatedNoEcosystem},
		{"cpe:2.3:a:acme:w:1.0:*:*:*:*:*:*:*", NotEvaluatedNoEcosystem},
		// A namespace that only shares a prefix is not the distro.
		{"pkg:deb/debianx/curl@1", NotEvaluatedNoEcosystem},
		// Configured feeds cover their own prefixes, at a PURL boundary.
		{"pkg:apk/acme/curl@8.0-r0", ""},
		{"pkg:apk/acme", ""},
		{"pkg:apk/acmex/curl@8.0-r0", NotEvaluatedNoEcosystem},
		{"pkg:generic/acme/agent@1.0", ""},
		{"pkg:generic/other@1.0", NotEvaluatedGenericPURL},
	}
	for _, tc := range tests {
		if got := NotEvaluatedReason(tc.purl, prefixes); got != tc.want {
			t.Errorf("NotEvaluatedReason(%q) = %q, want %q", tc.purl, got, tc.want)
		}
	}
}

// Every PURL the OSV client looks up by ecosystem is evaluated. The prefixes
// come from the client, so the two lists cannot drift (#739 review).
func TestEvaluablePrefixesCoverOSVEcosystemQueries(t *testing.T) {
	prefixes := EvaluablePrefixes(nil)
	for _, pre := range osv.EcosystemPURLPrefixes() {
		if got := NotEvaluatedReason(pre+"pkg@1.0", prefixes); got != "" {
			t.Errorf("%s is queried by ecosystem but reported %q", pre, got)
		}
	}
}

func TestEvaluablePrefixesWithoutFeeds(t *testing.T) {
	got := EvaluablePrefixes(nil)
	if want := len(osvPURLPrefixes) + len(osv.EcosystemPURLPrefixes()); len(got) != want {
		t.Fatalf("len = %d, want %d", len(got), want)
	}
	got[0] = "changed"
	if osvPURLPrefixes[0] == "changed" {
		t.Fatal("EvaluablePrefixes returned the package's own slice")
	}
	for _, p := range osvPURLPrefixes {
		if p != toLowerASCII(p) || p[len(p)-1] != '/' {
			t.Errorf("prefix %q must be lower case and end with /", p)
		}
	}
}

func toLowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

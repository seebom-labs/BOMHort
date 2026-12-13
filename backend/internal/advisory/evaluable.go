package advisory

import (
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

// Reasons a component is not evaluated by any advisory source (#634). A
// component without a finding is either clean or was never checked; these
// tell the two apart.
const (
	// NotEvaluatedNoPURL: the component has no PURL to look up.
	NotEvaluatedNoPURL = "no_purl"
	// NotEvaluatedGenericPURL: a pkg:generic PURL names no ecosystem, such
	// as syft's binary classifier output (pkg:generic/postgresql@16.16).
	NotEvaluatedGenericPURL = "generic_purl"
	// NotEvaluatedNoEcosystem: the PURL type or namespace has no OSV
	// ecosystem and no configured feed covers it.
	NotEvaluatedNoEcosystem = "no_ecosystem"
)

// osvPURLPrefixes are the PURL prefixes osv.dev answers for when it is
// queried by PURL. osv.dev returns an empty result, not an error, for any
// other PURL, so this list is the only way to tell "checked and clean" from
// "not checked". Each entry was checked against api.osv.dev with a known
// vulnerable version. Distro namespaces the OSV client queries by ecosystem
// instead, such as syft's pkg:rpm/rocky, come from osv.EcosystemPURLPrefixes,
// so this file and the client cannot disagree.
var osvPURLPrefixes = []string{
	"pkg:bitnami/",
	"pkg:cargo/",
	"pkg:composer/",
	"pkg:cran/",
	"pkg:gem/",
	"pkg:golang/",
	"pkg:hackage/",
	"pkg:hex/",
	"pkg:maven/",
	"pkg:npm/",
	"pkg:nuget/",
	"pkg:pub/",
	"pkg:pypi/",
	"pkg:swift/",
	"pkg:apk/alpine/",
	"pkg:apk/chainguard/",
	"pkg:apk/wolfi/",
	"pkg:deb/debian/",
	"pkg:deb/ubuntu/",
	"pkg:rpm/almalinux/",
	"pkg:rpm/mageia/",
	"pkg:rpm/openeuler/",
	"pkg:rpm/redhat/",
	"pkg:rpm/rocky-linux/",
	"pkg:rpm/suse/",
}

// EvaluablePrefixes returns the lower-case PURL prefixes some advisory source
// answers for: osv.dev's by PURL, those the OSV client queries by ecosystem,
// then those of the configured feeds.
//
// shortcut: a prefix cannot see qualifiers, so a pkg:rpm/rocky PURL without a
// distro release counts as evaluated although the client then sends the PURL
// as it is. Syft writes the distro qualifier for OS packages; revisit if a
// scanner omits it.
func EvaluablePrefixes(sources []Source) []string {
	out := append([]string(nil), osvPURLPrefixes...)
	out = append(out, osv.EcosystemPURLPrefixes()...)
	for _, s := range sources {
		out = append(out, s.Prefixes...)
	}
	return out
}

// NotEvaluatedReason returns why no advisory source evaluates purl, or ""
// when one does. prefixes is EvaluablePrefixes' result. A feed prefix counts
// at a PURL boundary only, as in Source.authority: pkg:apk/wolfi covers
// pkg:apk/wolfi/curl, not pkg:apk/wolfix/curl.
func NotEvaluatedReason(purl string, prefixes []string) string {
	p := strings.ToLower(strings.TrimSpace(purl))
	if p == "" {
		return NotEvaluatedNoPURL
	}
	for _, pre := range prefixes {
		if coversPURL(pre, p) {
			return ""
		}
	}
	if strings.HasPrefix(p, "pkg:generic/") {
		return NotEvaluatedGenericPURL
	}
	return NotEvaluatedNoEcosystem
}

// coversPURL reports whether the lower-case prefix pre covers the lower-case
// PURL p. The clickhouse package mirrors this rule in SQL.
func coversPURL(pre, p string) bool {
	if !strings.HasPrefix(p, pre) {
		return false
	}
	return strings.HasSuffix(pre, "/") || len(p) == len(pre) || strings.ContainsRune("/@?#", rune(p[len(pre)]))
}

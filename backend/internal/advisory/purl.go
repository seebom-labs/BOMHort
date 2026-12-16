package advisory

import (
	"regexp"
	"strings"

	pkgpurl "github.com/seebom-labs/bomhort/backend/internal/purl"
)

// purl is the part of a Package URL that advisory matching needs.
type purl struct {
	typ        string
	ns         string // namespace, lower-cased
	name       string
	key        string // "type/namespace/name", lower-cased, no version
	version    string
	qualifiers map[string]string
}

// PURL is the parsed form of a Package URL needed for advisory and private vulnerability matching.
type PURL = purl

// Type returns the PURL type (e.g. "npm", "pypi", "apk").
func (p PURL) Type() string { return p.typ }

// Key returns the lower-cased "type/namespace/name" key without version.
func (p PURL) Key() string { return p.key }

// Version returns the package version string.
func (p PURL) Version() string { return p.version }

// SourcePackage returns the normalized source-package PURL used by OSV
// distribution records (Debian/Alpine ?upstream= source package, and
// Red Hat rhel/centos -> redhat).
func (p PURL) SourcePackage() PURL { return sourcePackage(p) }

// VersionWithEpoch returns the package version with any ?epoch= qualifier
// folded in for Debian and RPM packages.
func (p PURL) VersionWithEpoch() string { return purlVersion(p) }

// ParsePURL reads pkg:type/namespace/name@version?qualifiers#subpath. It
// returns false for anything that is not a PURL.
func ParsePURL(s string) (PURL, bool) {
	return parsePURL(s)
}

// AffectedKey returns the package key ("type/namespace/name") an affected
// entry describes, and the distro release its ecosystem names ("3.18" for
// "Alpine:v3.18", "22.04" for "Ubuntu:22.04:LTS"), if any.
func AffectedKey(pkgPURL, ecosystem, name string) (key, release string) {
	return affectedKey(pkgPURL, ecosystem, name)
}

// parsePURL reads pkg:type/namespace/name@version?qualifiers#subpath through
// the shared parser. It returns false for anything that is not a PURL.
func parsePURL(s string) (purl, bool) {
	q, ok := pkgpurl.Parse(s)
	if !ok {
		return purl{}, false
	}
	return purl{typ: q.Type, ns: strings.ToLower(q.Namespace), name: q.Name, key: q.Key(), version: q.Version, qualifiers: q.Qualifiers}, true
}

// sourcePackage normalizes p to match OSV's record keying: Debian and Alpine
// records name the source package (kept in Syft's upstream qualifier), and
// Red Hat records cover rhel and centos packages under the redhat namespace.
func sourcePackage(p purl) purl {
	if p.typ == "rpm" && (p.ns == "rhel" || p.ns == "centos") {
		src := p
		src.ns = "redhat"
		src.key = (pkgpurl.PURL{Type: p.typ, Namespace: src.ns, Name: p.name}).Key()
		return src
	}
	if p.typ != "deb" && p.typ != "apk" {
		return p
	}
	name, version, _ := strings.Cut(strings.TrimSpace(p.qualifiers["upstream"]), "@")
	if name == "" {
		return p
	}
	src := p
	src.name = name
	src.key = (pkgpurl.PURL{Type: p.typ, Namespace: p.ns, Name: name}).Key()
	if version != "" {
		src.version = version
	}
	return src
}

// ecosystemPURL maps an OSV ecosystem (without its ":release" suffix) to the
// PURL type and namespace of its packages, for records that name a package
// by ecosystem and name only. Ecosystems missing here are matched through
// affected[].package.purl or not at all — never by guessing a namespace.
var ecosystemPURL = map[string]string{
	"alpine":         "apk/alpine",
	"wolfi":          "apk/wolfi",
	"chainguard":     "apk/chainguard",
	"debian":         "deb/debian",
	"ubuntu":         "deb/ubuntu",
	"almalinux":      "rpm/almalinux",
	"rocky linux":    "rpm/rocky-linux",
	"red hat":        "rpm/redhat",
	"opensuse":       "rpm/opensuse",
	"suse":           "rpm/suse",
	"mageia":         "rpm/mageia",
	"openeuler":      "rpm/openeuler",
	"azure linux":    "rpm/azurelinux",
	"npm":            "npm",
	"pypi":           "pypi",
	"go":             "golang",
	"crates.io":      "cargo",
	"rubygems":       "gem",
	"nuget":          "nuget",
	"packagist":      "composer",
	"hex":            "hex",
	"pub":            "pub",
	"maven":          "maven",
	"swifturl":       "swift",
	"github actions": "github",
}

// suseVersion matches a release number in a SUSE product name, with its
// service pack: "15 SP4", "15.6", "5.5", "12 SP2-LTSS".
var suseVersion = regexp.MustCompile(`(\d+(?:\.\d+)*)(?:[ -]SP(\d+))?`)

// suseRelease returns the release a SUSE or openSUSE product name stands
// for, in the form of the os-release VERSION_ID that SBOM generators put in
// the distro qualifier: "Leap 15.4" → "15.4", "Linux Enterprise Module for
// Basesystem 15 SP4" → "15.4", "Linux Enterprise Micro 5.5" → "5.5". The
// last number counts, so "Module for Python 3 15 SP5" is "15.5". ok is false
// for a product without a number, such as "Tumbleweed".
func suseRelease(product string) (release string, ok bool) {
	m := suseVersion.FindAllStringSubmatch(product, -1)
	if len(m) == 0 {
		return "", false
	}
	last := m[len(m)-1]
	if last[2] != "" {
		return last[1] + "." + last[2], true
	}
	return last[1], true
}

// parseEcosystemRelease parses an OSV ecosystem string and extracts the base
// ecosystem and the distro release. For Red Hat, ecosystems look like
// "Red Hat:enterprise_linux:9::baseos", "Red Hat:rhel_e4s:8.0::baseos" or
// "Red Hat:enterprise_linux:10.0", where the release token is the third part.
// SUSE and openSUSE ecosystems name a product ("openSUSE:Leap 15.4",
// "SUSE:Linux Enterprise Server 15 SP5"), whose release suseRelease reads.
func parseEcosystemRelease(ecosystem string) (eco, release string) {
	parts := strings.Split(ecosystem, ":")
	eco = strings.TrimSpace(parts[0])
	if len(parts) < 2 {
		return eco, ""
	}
	if strings.EqualFold(eco, "SUSE") || strings.EqualFold(eco, "openSUSE") {
		if rel, ok := suseRelease(strings.Join(parts[1:], ":")); ok {
			return eco, rel
		}
	}
	if strings.EqualFold(eco, "Red Hat") && len(parts) >= 3 {
		ver, _, _ := strings.Cut(parts[2], "::")
		return eco, strings.TrimSpace(ver)
	}
	ver, _, _ := strings.Cut(parts[1], ":")
	ver = strings.TrimPrefix(strings.TrimSpace(ver), "v")
	return eco, strings.TrimSpace(ver)
}

// affectedKey returns the package key ("type/namespace/name") an affected
// entry describes, and the distro release its ecosystem names ("3.18" for
// "Alpine:v3.18", "22.04" for "Ubuntu:22.04:LTS"), if any.
func affectedKey(pkgPURL, ecosystem, name string) (key, release string) {
	eco, rel := parseEcosystemRelease(ecosystem)
	release = rel
	if p, ok := parsePURL(pkgPURL); ok {
		return p.key, release
	}
	prefix, ok := ecosystemPURL[strings.ToLower(strings.TrimSpace(eco))]
	if !ok || name == "" {
		return "", release
	}
	n := strings.ToLower(name)
	if prefix == "maven" {
		n = strings.Replace(n, ":", "/", 1)
	}
	return prefix + "/" + n, release
}

// ReleaseMatches reports whether a PURL's distro qualifier is compatible with
// the release an affected entry is scoped to.
func ReleaseMatches(p PURL, release string) bool {
	return releaseMatches(p, release)
}

// releaseMatches reports whether a PURL's distro qualifier is compatible with
// the release an affected entry is scoped to. A PURL without the qualifier
// matches every release: the finding is kept rather than dropped.
// A minor-pinned PURL (e.g. "9.2" or "12.7") matches both its exact release and
// its major stream ("9" / "12"), whereas a major-only PURL (e.g. "centos-8")
// matches only the major stream so EUS minor streams ("8.4", "8.6") do not
// duplicate the same CVEs.
func releaseMatches(p purl, release string) bool {
	if release == "" {
		return true
	}
	// "debian-12", "alpine-3.18.4", "rhel-9.9", "bookworm".
	distro := pkgpurl.DistroRelease(p.qualifiers["distro"])
	if distro == "" {
		return true
	}
	if distro[0] < '0' || distro[0] > '9' {
		return strings.EqualFold(distro, release)
	}
	return distro == release || strings.HasPrefix(distro, release+".")
}

// purlVersion returns the version of p to use for range comparisons,
// including epoch for Debian and RPM packages when specified via the epoch qualifier.
func purlVersion(p purl) string {
	if p.typ == "deb" || p.typ == "rpm" {
		return pkgpurl.WithEpoch(p.version, p.qualifiers["epoch"])
	}
	return p.version
}

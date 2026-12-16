package advisory

import (
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

// Local evaluation (OSV_MODE=local, #547) matches packages against OSV
// records from a downloaded snapshot instead of asking osv.dev. The range
// evaluation and the version orders are the ones the feed matcher uses; what
// differs is that nothing is left to a backstop. The feed matcher may skip an
// entry it cannot evaluate because osv.dev answers for it; here an entry that
// cannot be evaluated makes the package's result incomplete, so a package
// that was not checked never looks clean.

// Reasons a package could not be evaluated locally. They describe the
// package or the records, never the snapshot (see internal/osvsnapshot).
const (
	// ReasonUnsupportedEcosystem: the PURL type (or distro namespace) maps to
	// no OSV export BOMHort evaluates: pkg:generic, pkg:oci, an unknown distro.
	ReasonUnsupportedEcosystem = "unsupported-ecosystem"
	// ReasonUnsupportedIdentity: the distro's OSV ecosystem needs identity a
	// PURL does not carry. Red Hat scopes records by product variant and
	// repository stream ("Red Hat:rhel_e4s:8.8::appstream"); picking one
	// would be a guess.
	ReasonUnsupportedIdentity = "unsupported-identity"
	// ReasonVendorBuild: a distro package whose version carries a vendor
	// repository's marker (see vendorMarkers). The distro's records describe
	// the distro's own build of that name.
	ReasonVendorBuild = "vendor-build"
	// ReasonMissingRelease: a distro package without a distro qualifier, with
	// a release a record cannot be compared with, or with a release the
	// snapshot has no records for at all (Alpine edge, Debian sid).
	ReasonMissingRelease = "missing-release"
	// ReasonMissingVersion: the PURL has no version.
	ReasonMissingVersion = "missing-version"
	// ReasonInvalidVersion: the version cannot be read in its ecosystem's
	// version syntax.
	ReasonInvalidVersion = "invalid-version"
	// ReasonUnsupportedRange: a record names the package with a range BOMHort
	// cannot evaluate: GIT (commit graph), or an ECOSYSTEM range of an
	// ecosystem without a version comparator (PyPI, Maven, NuGet, …).
	ReasonUnsupportedRange = "unsupported-range"
)

// LocalReasons lists the reasons in the order the docs present them.
var LocalReasons = []string{
	ReasonUnsupportedEcosystem,
	ReasonUnsupportedIdentity,
	ReasonVendorBuild,
	ReasonMissingRelease,
	ReasonMissingVersion,
	ReasonInvalidVersion,
	ReasonUnsupportedRange,
}

// languageExports maps a PURL type to the OSV export its advisories are
// published in. The keys must stay in step with ecosystemPURL, which records
// without a purl are indexed by.
var languageExports = map[string]string{
	"npm":      "npm",
	"pypi":     "PyPI",
	"golang":   "Go",
	"cargo":    "crates.io",
	"gem":      "RubyGems",
	"nuget":    "NuGet",
	"composer": "Packagist",
	"maven":    "Maven",
	"hex":      "Hex",
	"pub":      "Pub",
	"swift":    "SwiftURL",
}

// distroExport describes how a distro's packages map onto its OSV export.
type distroExport struct {
	export string
	// key is the "type/namespace" OSV records of the distro are indexed
	// under; Syft's namespace can differ ("rocky" vs "rocky-linux").
	key string
	// source: the distro's records name source packages (Debian, Ubuntu,
	// Alpine all publish arch=source), so a binary package is looked up by
	// the source name Syft records in the upstream qualifier.
	source bool
	// unsupported is the reason the distro cannot be evaluated yet.
	unsupported string
}

// distroExports maps a PURL "type/namespace" to its OSV export. A distro that
// is missing here is reported as unsupported, not matched by guessing.
var distroExports = map[string]distroExport{
	"deb/debian":      {export: "Debian", key: "deb/debian", source: true},
	"deb/ubuntu":      {export: "Ubuntu", key: "deb/ubuntu", source: true},
	"apk/alpine":      {export: "Alpine", key: "apk/alpine", source: true},
	"rpm/almalinux":   {export: "AlmaLinux", key: "rpm/almalinux"},
	"rpm/rocky":       {export: "Rocky Linux", key: "rpm/rocky-linux"},
	"rpm/rocky-linux": {export: "Rocky Linux", key: "rpm/rocky-linux"},
	"rpm/redhat":      {export: "Red Hat", unsupported: ReasonUnsupportedIdentity},
	"rpm/rhel":        {export: "Red Hat", unsupported: ReasonUnsupportedIdentity},
}

// vendorMarkers are version markers of vendor repositories that publish
// packages under the distro's names and releases: PGDG ("15.3-1.pgdg120+1",
// "16.4-1PGDG.rhel9") and MariaDB ("1:10.11.6+maria~deb12"). Their versions
// sort after the distro's, so matching them against the distro's records
// would count a vendor build as fixed whether or not it has the fix. Vendors
// without a marker (nginx.org's "1.31.9-1~bookworm") are not caught here.
var vendorMarkers = []string{"pgdg", "+maria"}

func vendorBuild(version string) bool {
	version = strings.ToLower(version)
	for _, m := range vendorMarkers {
		if strings.Contains(version, m) {
			return true
		}
	}
	return false
}

// Identity is a package as an OSV export names it.
type Identity struct {
	// Ecosystem is the OSV export directory the package's advisories are in
	// ("Debian", "npm"), which is also what a snapshot's coverage is
	// checked against.
	Ecosystem string
	// Key is the package key records are indexed by: for a distro that
	// publishes source packages it is the source package's.
	Key string
	// Version is compared against the records, with an rpm epoch folded in.
	Version string

	release  string // numeric distro release, "12.7", "22.04", "3.19.1"
	codename string // distro codename when that is all the SBOM gives
	p        purl
}

// LocalIdentity maps a PURL to the OSV identity it is evaluated under. It
// returns a Reason* value instead when the package cannot be evaluated; the
// Identity's Ecosystem is still set when the export is known, so coverage can
// report which ecosystem it belongs to.
func LocalIdentity(raw string) (Identity, string) {
	p, ok := parsePURL(raw)
	if !ok {
		return Identity{}, ReasonUnsupportedEcosystem
	}
	var id Identity
	if export, ok := languageExports[p.typ]; ok {
		id = Identity{Ecosystem: export, Key: localKey(p.key), Version: p.version, p: p}
	} else {
		ns, _, _ := strings.Cut(strings.TrimPrefix(p.key, p.typ+"/"), "/")
		d, ok := distroExports[p.typ+"/"+ns]
		if !ok {
			return Identity{}, ReasonUnsupportedEcosystem
		}
		if d.unsupported != "" {
			return Identity{Ecosystem: d.export}, d.unsupported
		}
		id = Identity{Ecosystem: d.export, p: p}
		name := p.key[strings.LastIndexByte(p.key, '/')+1:]
		version := p.version
		if d.source {
			if src, srcVersion := upstream(p.qualifiers["upstream"]); src != "" {
				name = strings.ToLower(src)
				if srcVersion != "" {
					version = srcVersion
				}
			}
		}
		if epoch := p.qualifiers["epoch"]; epoch != "" && version != "" && !strings.Contains(version, ":") {
			version = epoch + ":" + version
		}
		id.Key, id.Version = d.key+"/"+name, version
		if vendorBuild(p.version) {
			return id, ReasonVendorBuild
		}
		id.release, id.codename = distroRelease(p.qualifiers["distro"])
		if id.release == "" && id.codename == "" {
			return id, ReasonMissingRelease
		}
	}
	if id.Version == "" {
		return id, ReasonMissingVersion
	}
	id.p.key, id.p.version = id.Key, id.Version
	return id, ""
}

// upstream splits Syft's upstream qualifier, "name" or "name@version" (the
// source version only when it differs from the binary's).
func upstream(q string) (name, version string) {
	q = strings.TrimSpace(q)
	if q == "" {
		return "", ""
	}
	if n, v, ok := strings.Cut(q, "@"); ok {
		return strings.TrimSpace(n), strings.TrimSpace(v)
	}
	// dpkg's own spelling, "name (version)".
	if n, v, ok := strings.Cut(q, " ("); ok {
		return strings.TrimSpace(n), strings.TrimSuffix(strings.TrimSpace(v), ")")
	}
	return q, ""
}

// distroRelease reads Syft's distro qualifier: "debian-12.7", "alpine-3.19.1",
// "rocky-9.4", a bare "12", or a codename ("bookworm").
func distroRelease(q string) (release, codename string) {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return "", ""
	}
	v := q
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		v = v[i+1:]
	}
	v = strings.TrimPrefix(v, "v")
	if v != "" && v[0] >= '0' && v[0] <= '9' {
		return v, ""
	}
	return "", q
}

// localKey normalises a package key for local lookups. PyPI names compare
// after PEP 503 normalisation ("Typing_Extensions" is "typing-extensions"),
// everything else as parsePURL lower-cases it.
func localKey(key string) string {
	name, ok := strings.CutPrefix(key, "pypi/")
	if !ok {
		return key
	}
	var b strings.Builder
	sep := false
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' {
			sep = true
			continue
		}
		if sep && b.Len() > 0 {
			b.WriteByte('-')
		}
		sep = false
		b.WriteRune(r)
	}
	return "pypi/" + b.String()
}

// LocalKeys returns the keys a record is found under in a local snapshot.
func LocalKeys(e osv.VulnEntry) []string {
	keys := PackageKeys(e)
	for i, k := range keys {
		keys[i] = localKey(k)
	}
	return keys
}

// recordRelease reads the release an affected entry's ecosystem is scoped
// to. applies is false for a stream a plain distro package never belongs to,
// such as Ubuntu Pro or FIPS ("Ubuntu:Pro:18.04:LTS"): those packages carry
// their own versions and the SBOM cannot tell them apart.
func recordRelease(ecosystem string) (release string, applies bool) {
	segs := strings.Split(ecosystem, ":")[1:]
	switch {
	case len(segs) == 0:
		return "", true
	case len(segs) == 2 && strings.EqualFold(segs[1], "LTS"):
	case len(segs) != 1:
		return "", false
	}
	release = strings.TrimPrefix(strings.TrimSpace(segs[0]), "v")
	if release == "" || release[0] < '0' || release[0] > '9' {
		return "", false
	}
	return release, true
}

// EntryRelease is the distro release one affected entry is scoped to.
type EntryRelease struct {
	Ecosystem string // OSV export, "Debian"
	Release   string // "12"
	Codename  string // "bookworm", from the entry's purl
}

// RecordReleases returns the distro releases a record's entries are scoped
// to. A snapshot collects them to tell a release it has no records for from
// one whose packages simply have no advisories.
func RecordReleases(e osv.VulnEntry) []EntryRelease {
	var out []EntryRelease
	for _, a := range e.Affected {
		base, _, _ := strings.Cut(a.Package.Ecosystem, ":")
		release, stream := recordRelease(a.Package.Ecosystem)
		if !stream {
			continue
		}
		r := EntryRelease{Ecosystem: strings.TrimSpace(base), Release: release}
		if rp, ok := parsePURL(a.Package.PURL); ok {
			r.Codename = strings.ToLower(rp.qualifiers["distro"])
		}
		if r.Release != "" || r.Codename != "" {
			out = append(out, r)
		}
	}
	return out
}

// Distro reports whether the package is a distro package scoped to a release.
func (id Identity) Distro() bool { return id.release != "" || id.codename != "" }

// ReleaseApplies reports whether an affected entry scoped to release (or to a
// codename, from its purl) covers the package. decidable is false when the
// two cannot be compared, e.g. the SBOM gives only a codename and the record
// only a number.
func (id Identity) ReleaseApplies(release, codename string) (applies, decidable bool) {
	switch {
	case release == "" && codename == "":
		return true, true
	case id.release != "" && release != "":
		return id.release == release || strings.HasPrefix(id.release, release+"."), true
	case id.codename != "" && codename != "":
		return strings.EqualFold(id.codename, codename), true
	}
	return false, false
}

// LocalVerdict is what one record says about one package.
type LocalVerdict struct {
	// Applies: the record has an entry for the package (and its release).
	Applies bool
	// Affected: the package's version is affected.
	Affected bool
	// Incomplete is set when an entry applies but could not be evaluated
	// and no other entry already found the version affected.
	Incomplete string
}

// EvaluateLocal evaluates record e for the package. Withdrawn records never
// match. An affected result wins over an incomplete one: a version that one
// entry shows affected is affected whatever another entry could not tell.
func EvaluateLocal(e osv.VulnEntry, id Identity) LocalVerdict {
	var v LocalVerdict
	if e.Withdrawn != "" || id.Key == "" {
		return v
	}
	for _, a := range e.Affected {
		key, _ := affectedKey(a.Package.PURL, a.Package.Ecosystem, a.Package.Name)
		if localKey(key) != id.Key {
			continue
		}
		release, stream := recordRelease(a.Package.Ecosystem)
		if !stream {
			continue
		}
		codename := ""
		if rp, ok := parsePURL(a.Package.PURL); ok {
			codename = strings.ToLower(rp.qualifiers["distro"])
		}
		applies, decidable := id.ReleaseApplies(release, codename)
		if !decidable {
			v.Applies = true
			v.Incomplete = firstReason(v.Incomplete, ReasonMissingRelease)
			continue
		}
		if !applies {
			continue
		}
		v.Applies = true
		affected, reason := evaluateLocalEntry(a, id)
		if affected {
			return LocalVerdict{Applies: true, Affected: true}
		}
		if reason != "" {
			v.Incomplete = firstReason(v.Incomplete, reason)
		}
	}
	return v
}

// evaluateLocalEntry follows the OSV evaluation algorithm for one affected
// entry: the version is affected if it is listed explicitly or falls in any
// range. reason is set when a range could not be evaluated and the version
// is not listed, i.e. when "not affected" would be a guess.
func evaluateLocalEntry(a osv.Affected, id Identity) (affected bool, reason string) {
	for _, v := range a.Versions {
		if v == id.Version {
			return true, ""
		}
	}
	if len(a.Ranges) == 0 && len(a.Versions) == 0 {
		// Neither versions nor ranges: the record does not say which
		// versions are affected.
		return false, ReasonUnsupportedRange
	}
	for _, r := range a.Ranges {
		var cmp compareFunc
		switch strings.ToUpper(r.Type) {
		case "SEMVER":
			cmp = compareSemver
		case "ECOSYSTEM":
			cmp = comparatorFor(id.p.typ)
		}
		if cmp == nil {
			reason = firstReason(reason, ReasonUnsupportedRange)
			continue
		}
		if _, ok := cmp(id.Version, id.Version); !ok {
			reason = firstReason(reason, ReasonInvalidVersion)
			continue
		}
		hit, ok := evalRange(r.Events, id.Version, cmp)
		if !ok {
			reason = firstReason(reason, ReasonUnsupportedRange)
			continue
		}
		if hit {
			return true, ""
		}
	}
	return false, reason
}

func firstReason(cur, next string) string {
	if cur != "" {
		return cur
	}
	return next
}

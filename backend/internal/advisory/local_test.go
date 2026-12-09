package advisory

import (
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

func TestLocalIdentity(t *testing.T) {
	cases := []struct {
		name      string
		purl      string
		ecosystem string
		key       string
		version   string
		reason    string
	}{
		{
			name:      "debian binary looked up by its source package",
			purl:      "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&upstream=openssl&distro=debian-12.7",
			ecosystem: "Debian", key: "deb/debian/openssl", version: "3.0.11-1~deb12u2",
		},
		{
			name:      "debian source version differs from the binary's (binNMU)",
			purl:      "pkg:deb/debian/libfoo1@1.2-3%2Bb1?upstream=foo%401.2-3&distro=debian-12",
			ecosystem: "Debian", key: "deb/debian/foo", version: "1.2-3",
		},
		{
			name:      "debian package that is its own source",
			purl:      "pkg:deb/debian/bash@5.2.15-2%2Bb2?arch=arm64&distro=debian-12",
			ecosystem: "Debian", key: "deb/debian/bash", version: "5.2.15-2+b2",
		},
		{
			name:      "ubuntu",
			purl:      "pkg:deb/ubuntu/libc6@2.39-0ubuntu8.3?upstream=glibc&distro=ubuntu-24.04",
			ecosystem: "Ubuntu", key: "deb/ubuntu/glibc", version: "2.39-0ubuntu8.3",
		},
		{
			name:      "alpine subpackage looked up by its origin",
			purl:      "pkg:apk/alpine/libcrypto3@3.1.4-r0?arch=x86_64&upstream=openssl&distro=alpine-3.19.1",
			ecosystem: "Alpine", key: "apk/alpine/openssl", version: "3.1.4-r0",
		},
		{
			name:      "rocky: Syft's namespace, epoch folded into the version",
			purl:      "pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?arch=x86_64&epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm&distro=rocky-9.4",
			ecosystem: "Rocky Linux", key: "rpm/rocky-linux/openssl-libs", version: "1:3.0.7-27.el9",
		},
		{
			name:      "almalinux",
			purl:      "pkg:rpm/almalinux/bash@5.1.8-9.el9?arch=aarch64&distro=almalinux-9.4",
			ecosystem: "AlmaLinux", key: "rpm/almalinux/bash", version: "5.1.8-9.el9",
		},
		{
			name:      "npm scoped",
			purl:      "pkg:npm/%40babel/traverse@7.22.0",
			ecosystem: "npm", key: "npm/@babel/traverse", version: "7.22.0",
		},
		{
			name:      "packagist",
			purl:      "pkg:composer/symfony/http-kernel@5.4.20",
			ecosystem: "Packagist", key: "composer/symfony/http-kernel", version: "5.4.20",
		},
		{
			name:      "pypi name normalised",
			purl:      "pkg:pypi/Typing_Extensions@4.7.0",
			ecosystem: "PyPI", key: "pypi/typing-extensions", version: "4.7.0",
		},
		{
			name: "red hat needs identity a purl does not carry", purl: "pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?distro=rhel-9.4",
			ecosystem: "Red Hat", reason: ReasonUnsupportedIdentity,
		},
		{
			name:      "pgdg build under debian's name",
			purl:      "pkg:deb/debian/postgresql-15@15.3-1.pgdg120+1?arch=amd64&distro=debian-12.7",
			ecosystem: "Debian", key: "deb/debian/postgresql-15", version: "15.3-1.pgdg120+1", reason: ReasonVendorBuild,
		},
		{
			name:      "mariadb build, marker in the binary version only",
			purl:      "pkg:deb/debian/mariadb-server@1:10.11.6+maria~deb12?arch=amd64&upstream=mariadb&distro=debian-12.7",
			ecosystem: "Debian", key: "deb/debian/mariadb", version: "1:10.11.6+maria~deb12", reason: ReasonVendorBuild,
		},
		{
			name:      "pgdg rpm on rocky",
			purl:      "pkg:rpm/rocky/postgresql16-libs@16.4-1PGDG.rhel9?arch=x86_64&distro=rocky-9.4",
			ecosystem: "Rocky Linux", key: "rpm/rocky-linux/postgresql16-libs", version: "16.4-1PGDG.rhel9", reason: ReasonVendorBuild,
		},
		{
			name:      "debian's own postgresql is not a vendor build",
			purl:      "pkg:deb/debian/postgresql-15@15.3-0+deb12u1?arch=amd64&distro=debian-12.7",
			ecosystem: "Debian", key: "deb/debian/postgresql-15", version: "15.3-0+deb12u1",
		},
		{
			name: "distro package without a distro qualifier", purl: "pkg:deb/debian/bash@5.2.15-2",
			ecosystem: "Debian", key: "deb/debian/bash", version: "5.2.15-2", reason: ReasonMissingRelease,
		},
		{name: "generic", purl: "pkg:generic/postgresql@16.16", reason: ReasonUnsupportedEcosystem},
		{name: "unknown distro", purl: "pkg:deb/raspbian/bash@5.2?distro=raspbian-12", reason: ReasonUnsupportedEcosystem},
		{name: "not a purl", purl: "cpe:2.3:a:openssl:openssl:3.0.7", reason: ReasonUnsupportedEcosystem},
		{name: "no version", purl: "pkg:npm/lodash", ecosystem: "npm", key: "npm/lodash", reason: ReasonMissingVersion},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id, reason := LocalIdentity(c.purl)
			if reason != c.reason {
				t.Fatalf("reason = %q, want %q", reason, c.reason)
			}
			if id.Ecosystem != c.ecosystem || id.Key != c.key || id.Version != c.version {
				t.Fatalf("identity = {%q %q %q}, want {%q %q %q}", id.Ecosystem, id.Key, id.Version, c.ecosystem, c.key, c.version)
			}
		})
	}
}

func identityOf(t *testing.T, purl string) Identity {
	t.Helper()
	id, reason := LocalIdentity(purl)
	if reason != "" {
		t.Fatalf("LocalIdentity(%s): %s", purl, reason)
	}
	return id
}

func entry(ecosystem, name, purl string, versions []string, ranges ...osv.Range) osv.Affected {
	return osv.Affected{
		Package:  osv.AffectedPackage{Ecosystem: ecosystem, Name: name, PURL: purl},
		Versions: versions,
		Ranges:   ranges,
	}
}

func rng(typ string, events ...osv.Event) osv.Range { return osv.Range{Type: typ, Events: events} }

func intro(v string) osv.Event   { return osv.Event{Introduced: v} }
func fixed(v string) osv.Event   { return osv.Event{Fixed: v} }
func lastAff(v string) osv.Event { return osv.Event{LastAffected: v} }
func limit(v string) osv.Event   { return osv.Event{Limit: v} }

func TestEvaluateLocal(t *testing.T) {
	debian12 := func(ranges ...osv.Range) osv.VulnEntry {
		return osv.VulnEntry{ID: "DEBIAN-CVE-1", Affected: []osv.Affected{
			entry("Debian:12", "openssl", "pkg:deb/debian/openssl?arch=source&distro=bookworm", nil, ranges...),
		}}
	}
	npmRec := func(versions []string, ranges ...osv.Range) osv.VulnEntry {
		return osv.VulnEntry{ID: "GHSA-1", Affected: []osv.Affected{entry("npm", "lodash", "pkg:npm/lodash", versions, ranges...)}}
	}

	cases := []struct {
		name   string
		rec    osv.VulnEntry
		purl   string
		want   LocalVerdict
		reason string
	}{
		{
			name: "deb below the fixed backport",
			rec:  debian12(rng("ECOSYSTEM", intro("0"), fixed("3.0.11-1~deb12u2"))),
			purl: "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?upstream=openssl&distro=debian-12.7",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "deb exactly at the fixed version",
			rec:  debian12(rng("ECOSYSTEM", intro("0"), fixed("3.0.11-1~deb12u2"))),
			purl: "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?upstream=openssl&distro=debian-12.7",
			want: LocalVerdict{Applies: true},
		},
		{
			name: "deb codename matched against the record's purl",
			rec:  debian12(rng("ECOSYSTEM", intro("0"), fixed("3.0.11-1~deb12u2"))),
			purl: "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?upstream=openssl&distro=bookworm",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "deb entry of another release does not apply",
			rec:  debian12(rng("ECOSYSTEM", intro("0"), fixed("3.0.11-1~deb12u2"))),
			purl: "pkg:deb/debian/libssl3@3.0.11-1~deb11u1?upstream=openssl&distro=debian-11.9",
			want: LocalVerdict{},
		},
		{
			name: "deb epoch beats the upstream version",
			rec:  debian12(rng("ECOSYSTEM", intro("0"), fixed("1:2.0-1"))),
			purl: "pkg:deb/debian/openssl@3.0-1?distro=debian-12",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "ubuntu LTS ecosystem",
			rec: osv.VulnEntry{ID: "UBUNTU-CVE-1", Affected: []osv.Affected{
				entry("Ubuntu:22.04:LTS", "openssl", "pkg:deb/ubuntu/openssl?arch=source&distro=jammy", nil, rng("ECOSYSTEM", intro("0"), fixed("3.0.2-0ubuntu1.15"))),
			}},
			purl: "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.14?upstream=openssl&distro=ubuntu-22.04",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "ubuntu pro stream never applies to a plain package",
			rec: osv.VulnEntry{ID: "UBUNTU-CVE-2", Affected: []osv.Affected{
				entry("Ubuntu:Pro:22.04:LTS", "openssl", "pkg:deb/ubuntu/openssl?arch=source&distro=jammy", nil, rng("ECOSYSTEM", intro("0"), fixed("3.0.2-0ubuntu1.15+esm1"))),
			}},
			purl: "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.14?upstream=openssl&distro=ubuntu-22.04",
			want: LocalVerdict{},
		},
		{
			name: "alpine revision",
			rec: osv.VulnEntry{ID: "ALPINE-CVE-1", Affected: []osv.Affected{
				entry("Alpine:v3.19", "openssl", "pkg:apk/alpine/openssl?arch=source", nil, rng("ECOSYSTEM", intro("0"), fixed("3.1.4-r1"))),
			}},
			purl: "pkg:apk/alpine/libcrypto3@3.1.4-r0?upstream=openssl&distro=alpine-3.19.1",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "rpm epoch from the qualifier keeps a fixed package fixed",
			rec: osv.VulnEntry{ID: "RLSA-1", Affected: []osv.Affected{
				entry("Rocky Linux:9", "openssl-libs", "pkg:rpm/rocky-linux/openssl-libs?distro=rocky-linux-9&epoch=1", nil, rng("ECOSYSTEM", intro("0"), fixed("1:3.0.7-24.el9"))),
			}},
			purl: "pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?epoch=1&distro=rocky-9.4",
			want: LocalVerdict{Applies: true},
		},
		{
			name: "rpm below the fix",
			rec: osv.VulnEntry{ID: "RLSA-2", Affected: []osv.Affected{
				entry("Rocky Linux:9", "ghostscript", "pkg:rpm/rocky-linux/ghostscript?distro=rocky-linux-9&epoch=0", nil, rng("ECOSYSTEM", intro("0"), fixed("0:9.54.0-20.el9_9.1"))),
			}},
			purl: "pkg:rpm/rocky/ghostscript@9.54.0-19.el9?distro=rocky-9.6",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "semver prerelease below the fix",
			rec:  npmRec(nil, rng("SEMVER", intro("0"), fixed("4.17.21"))),
			purl: "pkg:npm/lodash@4.17.21-rc.1",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "explicit version",
			rec:  npmRec([]string{"4.17.20"}),
			purl: "pkg:npm/lodash@4.17.20",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "multiple intervals, version in the gap",
			rec:  npmRec(nil, rng("SEMVER", intro("1.0.0"), fixed("1.2.0"), intro("2.0.0"), fixed("2.1.0"))),
			purl: "pkg:npm/lodash@1.5.0",
			want: LocalVerdict{Applies: true},
		},
		{
			name: "multiple intervals, version in the second one",
			rec:  npmRec(nil, rng("SEMVER", intro("1.0.0"), fixed("1.2.0"), intro("2.0.0"), fixed("2.1.0"))),
			purl: "pkg:npm/lodash@2.0.5",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "last_affected is inclusive",
			rec:  npmRec(nil, rng("SEMVER", intro("0"), lastAff("4.17.20"))),
			purl: "pkg:npm/lodash@4.17.20",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "after last_affected",
			rec:  npmRec(nil, rng("SEMVER", intro("0"), lastAff("4.17.20"))),
			purl: "pkg:npm/lodash@4.17.21",
			want: LocalVerdict{Applies: true},
		},
		{
			name: "limit ends the range",
			rec:  npmRec(nil, rng("SEMVER", intro("0"), limit("5.0.0"))),
			purl: "pkg:npm/lodash@5.0.0",
			want: LocalVerdict{Applies: true},
		},
		{
			name: "withdrawn record never matches",
			rec: func() osv.VulnEntry {
				e := npmRec(nil, rng("SEMVER", intro("0")))
				e.Withdrawn = "2024-01-01T00:00:00Z"
				return e
			}(),
			purl: "pkg:npm/lodash@1.0.0",
			want: LocalVerdict{},
		},
		{
			name: "GIT range is unsupported, not clean",
			rec:  npmRec(nil, rng("GIT", intro("abc123"), fixed("def456"))),
			purl: "pkg:npm/lodash@1.0.0",
			want: LocalVerdict{Applies: true, Incomplete: ReasonUnsupportedRange},
		},
		{
			name: "an affected range wins over an unsupported one",
			rec:  npmRec(nil, rng("GIT", intro("abc123")), rng("SEMVER", intro("0"), fixed("2.0.0"))),
			purl: "pkg:npm/lodash@1.0.0",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "ECOSYSTEM range without a comparator is unsupported",
			rec: osv.VulnEntry{ID: "GHSA-2", Affected: []osv.Affected{
				entry("Packagist", "symfony/http-kernel", "", nil, rng("ECOSYSTEM", intro("5.0.0"), fixed("5.4.21"))),
			}},
			purl: "pkg:composer/symfony/http-kernel@5.4.20",
			want: LocalVerdict{Applies: true, Incomplete: ReasonUnsupportedRange},
		},
		{
			name: "explicitly listed version is affected without a comparator",
			rec: osv.VulnEntry{ID: "GHSA-3", Affected: []osv.Affected{
				entry("Packagist", "symfony/http-kernel", "", []string{"5.4.20"}, rng("ECOSYSTEM", intro("5.0.0"), fixed("5.4.21"))),
			}},
			purl: "pkg:composer/symfony/http-kernel@5.4.20",
			want: LocalVerdict{Applies: true, Affected: true},
		},
		{
			name: "unparsable version",
			rec:  debian12(rng("ECOSYSTEM", intro("0"), fixed("3.0.11-1~deb12u2"))),
			purl: "pkg:deb/debian/openssl@git-snapshot?distro=debian-12",
			want: LocalVerdict{Applies: true, Incomplete: ReasonInvalidVersion},
		},
		{
			name: "entry with neither versions nor ranges",
			rec:  npmRec(nil),
			purl: "pkg:npm/lodash@1.0.0",
			want: LocalVerdict{Applies: true, Incomplete: ReasonUnsupportedRange},
		},
		{
			name: "codename only on the package, number only on the record",
			rec: osv.VulnEntry{ID: "ALPINE-CVE-2", Affected: []osv.Affected{
				entry("Alpine:v3.19", "openssl", "pkg:apk/alpine/openssl?arch=source", nil, rng("ECOSYSTEM", intro("0"), fixed("3.1.4-r1"))),
			}},
			purl: "pkg:apk/alpine/openssl@3.1.4-r0?distro=edge",
			want: LocalVerdict{Applies: true, Incomplete: ReasonMissingRelease},
		},
		{
			name: "other package",
			rec:  npmRec(nil, rng("SEMVER", intro("0"))),
			purl: "pkg:npm/underscore@1.0.0",
			want: LocalVerdict{},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := EvaluateLocal(c.rec, identityOf(t, c.purl))
			if got != c.want {
				t.Fatalf("EvaluateLocal = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestLocalKeysNormalisePyPI(t *testing.T) {
	e := osv.VulnEntry{ID: "PYSEC-1", Affected: []osv.Affected{entry("PyPI", "Typing_Extensions", "", nil)}}
	keys := LocalKeys(e)
	if len(keys) != 1 || keys[0] != "pypi/typing-extensions" {
		t.Fatalf("LocalKeys = %v", keys)
	}
	if id := identityOf(t, "pkg:pypi/typing.extensions@4.7.0"); id.Key != keys[0] {
		t.Fatalf("identity key %q does not match record key %q", id.Key, keys[0])
	}
}

func TestRecordReleases(t *testing.T) {
	e := osv.VulnEntry{ID: "DEBIAN-CVE-2", Affected: []osv.Affected{
		entry("Debian:12", "php-twig", "pkg:deb/debian/php-twig?arch=source&distro=bookworm", nil),
		entry("Ubuntu:Pro:22.04:LTS", "php-twig", "", nil),
		entry("npm", "twig", "", nil),
	}}
	got := RecordReleases(e)
	if len(got) != 1 || got[0] != (EntryRelease{Ecosystem: "Debian", Release: "12", Codename: "bookworm"}) {
		t.Fatalf("RecordReleases = %+v", got)
	}
}

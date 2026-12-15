// Package purl parses Package URLs (pkg:type/namespace/name@version?qualifiers#subpath)
// and the distro release in their qualifiers. The advisory matcher and the
// OSV client both use it, so a PURL is read the same way on the query side
// and on the matching side (#598).
package purl

import (
	"net/url"
	"strings"
)

// PURL is a parsed Package URL. Type is lower-cased; namespace, name and
// qualifier values are unescaped; qualifier keys are lower-cased.
type PURL struct {
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
}

// Parse reads pkg:type/namespace/name@version?qualifiers#subpath. It returns
// false for anything that is not a PURL.
func Parse(s string) (PURL, bool) {
	var p PURL
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "pkg:")
	if !ok {
		return p, false
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		p.Qualifiers = map[string]string{}
		for _, kv := range strings.Split(rest[i+1:], "&") {
			k, v, _ := strings.Cut(kv, "=")
			if dv, err := url.QueryUnescape(v); err == nil {
				v = dv
			}
			p.Qualifiers[strings.ToLower(k)] = v
		}
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		v := rest[i+1:]
		if dv, err := url.PathUnescape(v); err == nil {
			v = dv
		}
		p.Version, rest = v, rest[:i]
	}
	rest = strings.Trim(rest, "/")
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || typ == "" || path == "" {
		return p, false
	}
	if dp, err := url.PathUnescape(path); err == nil {
		path = dp
	}
	p.Type = strings.ToLower(typ)
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		p.Namespace, p.Name = path[:i], path[i+1:]
	} else {
		p.Name = path
	}
	return p, true
}

// Key returns the lower-cased "type/namespace/name" without the version.
func (p PURL) Key() string {
	if p.Namespace == "" {
		return p.Type + "/" + strings.ToLower(p.Name)
	}
	return p.Type + "/" + strings.ToLower(p.Namespace+"/"+p.Name)
}

// debianCodenames and ubuntuCodenames map release codenames, which Syft
// sometimes writes into the distro qualifier, to release numbers.
var debianCodenames = map[string]string{
	"buzz": "1.1", "rex": "1.2", "bo": "1.3", "hamm": "2.0", "slink": "2.1",
	"potato": "2.2", "woody": "3.0", "sarge": "3.1", "etch": "4.0",
	"lenny": "5.0", "squeeze": "6.0", "wheezy": "7", "jessie": "8",
	"stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12",
	"trixie": "13", "forky": "14", "sid": "unstable",
}

var ubuntuCodenames = map[string]string{
	"precise": "12.04", "trusty": "14.04", "xenial": "16.04", "yakkety": "16.10",
	"zesty": "17.04", "artful": "17.10", "bionic": "18.04", "cosmic": "18.10",
	"disco": "19.04", "eoan": "19.10", "focal": "20.04", "groovy": "20.10",
	"hirsute": "21.04", "impish": "21.10", "jammy": "22.04", "kinetic": "22.10",
	"lunar": "23.04", "mantic": "23.10", "noble": "24.04", "oracular": "24.10",
	"plucky": "25.04", "questing": "25.10", "resolute": "26.04",
}

// bareDistroNames are qualifiers that name a distribution but no release,
// such as "distro=ubuntu" or "distro=rocky-linux". They carry no release, so
// DistroRelease reports none for them: advisory matching then keeps its
// findings, exactly as it does for a PURL without a distro qualifier. Without
// this list the name below the last "-" ("ubuntu", "linux") is returned, and
// matching reads it as a release that matches nothing.
var bareDistroNames = map[string]struct{}{
	"almalinux": {}, "alpine": {}, "amazonlinux": {}, "azurelinux": {},
	"centos": {}, "chainguard": {}, "debian": {}, "fedora": {}, "mageia": {},
	"openeuler": {}, "opensuse": {}, "opensuse-leap": {},
	"opensuse-tumbleweed": {}, "oraclelinux": {}, "redhat": {},
	"rhel": {}, "rocky": {}, "rocky-linux": {}, "sles": {}, "suse": {},
	"ubuntu": {}, "wolfi": {},
}

// HasVersion reports whether s carries a non-empty version: an '@' after the
// last '/' of the path, followed by at least one character. The '@' of an
// npm scope is not a version separator, so "pkg:npm/@scope/name" has none,
// and neither has "pkg:npm/name@" (an empty version some generators emit).
func HasVersion(s string) bool {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "pkg:")
	if !ok {
		return false
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	at := strings.LastIndexByte(rest, '@')
	return at > strings.LastIndexByte(rest, '/') && at < len(rest)-1
}

// DistroRelease returns the release a distro qualifier names: "12.7" for
// "debian-12.7", "3.19.1" for "alpine-3.19.1" or "3.19.1", "9.9" for
// "rhel-9.9", "12" for "bookworm", "22.04" for "jammy". It returns "" for
// an empty qualifier and for a qualifier that names only a distribution.
// Unknown codenames are returned lower-cased as they are.
func DistroRelease(distro string) string {
	d := strings.ToLower(strings.TrimSpace(distro))
	if _, ok := bareDistroNames[d]; ok {
		return ""
	}
	if i := strings.LastIndexByte(d, '-'); i >= 0 {
		d = d[i+1:]
	}
	d = strings.TrimPrefix(d, "v")
	if rel, ok := debianCodenames[d]; ok {
		return rel
	}
	if rel, ok := ubuntuCodenames[d]; ok {
		return rel
	}
	return d
}

// WithEpoch prepends epoch to version ("1:2.66-4") when epoch is non-empty
// and version does not already carry one.
func WithEpoch(version, epoch string) string {
	epoch = strings.TrimSpace(epoch)
	if epoch != "" && version != "" && !strings.Contains(version, ":") {
		return epoch + ":" + version
	}
	return version
}

package purl

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		in                          string
		typ, ns, name, version, key string
		distro                      string
	}{
		{"pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&distro=debian-12.7&upstream=openssl",
			"deb", "debian", "libssl3", "3.0.11-1~deb12u1", "deb/debian/libssl3", "debian-12.7"},
		{"pkg:npm/%40angular/core@17.3.1", "npm", "@angular", "core", "17.3.1", "npm/@angular/core", ""},
		{"pkg:golang/github.com/Sirupsen/Logrus@v1.9.0", "golang", "github.com/Sirupsen", "Logrus", "v1.9.0", "golang/github.com/sirupsen/logrus", ""},
		{"pkg:pypi/requests@2.31.0#src", "pypi", "", "requests", "2.31.0", "pypi/requests", ""},
		{"PKG:not-really", "", "", "", "", "", ""},
	}
	for _, tt := range tests {
		p, ok := Parse(tt.in)
		if tt.typ == "" {
			if ok {
				t.Errorf("Parse(%q) = %+v, want no PURL", tt.in, p)
			}
			continue
		}
		if !ok || p.Type != tt.typ || p.Namespace != tt.ns || p.Name != tt.name || p.Version != tt.version || p.Key() != tt.key {
			t.Errorf("Parse(%q) = %+v key %q, want %s %s %s %s key %s", tt.in, p, p.Key(), tt.typ, tt.ns, tt.name, tt.version, tt.key)
		}
		if p.Qualifiers["distro"] != tt.distro {
			t.Errorf("Parse(%q) distro = %q, want %q", tt.in, p.Qualifiers["distro"], tt.distro)
		}
	}
	if p, _ := Parse("pkg:deb/debian/util-linux@2.38.1?upstream=util-linux%402.38.1-5%2Bdeb12u3"); p.Qualifiers["upstream"] != "util-linux@2.38.1-5+deb12u3" {
		t.Errorf("upstream qualifier not unescaped: %q", p.Qualifiers["upstream"])
	}
}

func TestDistroRelease(t *testing.T) {
	cases := map[string]string{
		"debian-12.7":   "12.7",
		"alpine-3.19.1": "3.19.1",
		"3.20.0":        "3.20.0",
		"rhel-9.9":      "9.9",
		"rocky-9.2":     "9.2",
		"bookworm":      "12",
		"Debian-Trixie": "13",
		"jammy":         "22.04",
		"ubuntu-22.04":  "22.04",
		"v3.18":         "3.18",
		"":              "",
		// A qualifier that names a distribution but no release carries no
		// release to match against, so it must not invent one.
		"ubuntu":              "",
		"Debian":              "",
		"alpine":              "",
		"rocky-linux":         "",
		"rhel":                "",
		"opensuse":            "",
		"opensuse-leap":       "",
		"opensuse-tumbleweed": "",
		// A release after the name is still read as the release.
		"opensuse-leap-15.5": "15.5",
		// The current Ubuntu release must not fall through to its codename.
		"ubuntu-questing": "25.10",
		"questing":        "25.10",
		"ubuntu-xenial":   "16.04",
		"kinetic":         "22.10",
	}
	for in, want := range cases {
		if got := DistroRelease(in); got != want {
			t.Errorf("DistroRelease(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestUbuntuCodenamesComplete checks that every codename in the table resolves,
// bare and with the "ubuntu-" prefix. It cannot catch a codename missing from
// the table; the explicit cases in TestDistroRelease pin those.
func TestUbuntuCodenamesComplete(t *testing.T) {
	for code, rel := range ubuntuCodenames {
		if got := DistroRelease(code); got != rel {
			t.Errorf("DistroRelease(%q) = %q, want %q", code, got, rel)
		}
		if got := DistroRelease("ubuntu-" + code); got != rel {
			t.Errorf("DistroRelease(%q) = %q, want %q", "ubuntu-"+code, got, rel)
		}
	}
}

func TestWithEpoch(t *testing.T) {
	cases := []struct {
		version, epoch, want string
	}{
		{"2.66-4+deb12u3+b1", "1", "1:2.66-4+deb12u3+b1"},
		{"1:2.66-4+deb12u3+b1", "1", "1:2.66-4+deb12u3+b1"},
		{"2.66-4+deb12u3+b1", "", "2.66-4+deb12u3+b1"},
		{"2.66-4+deb12u3+b1", " 2 ", "2:2.66-4+deb12u3+b1"},
		{"", "1", ""},
	}
	for _, tc := range cases {
		if got := WithEpoch(tc.version, tc.epoch); got != tc.want {
			t.Errorf("WithEpoch(%q, %q) = %q, want %q", tc.version, tc.epoch, got, tc.want)
		}
	}
}

func TestHasVersion(t *testing.T) {
	cases := map[string]bool{
		"pkg:npm/lodash@4.17.21":                                           true,
		"pkg:npm/%40angular/core@17.3.1":                                   true,
		"pkg:deb/debian/openssl@3.0.11-1?distro=debian-12":                 true,
		"pkg:golang/github.com/a/b@v0.0.0-20240101000000-abcdef123456#sub": true,
		"pkg:npm/lodash":                       false,
		"pkg:npm/lodash@":                      false, // empty version, e.g. mikebom output
		"pkg:npm/@babel/core":                  false, // scope '@', not a version
		"pkg:npm/%40babel/core":                false,
		"pkg:maven/org.keycloak/keycloak-core": false,
		"pkg:pypi/jinja2?repository_url=https://x.example/@simple": false,
		"":               false,
		"not-a-purl@1.0": false,
	}
	for in, want := range cases {
		if got := HasVersion(in); got != want {
			t.Errorf("HasVersion(%q) = %v, want %v", in, got, want)
		}
	}
}

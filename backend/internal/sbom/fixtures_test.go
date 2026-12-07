package sbom

import (
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParse_CycloneDX16AndSPDX301Fixtures(t *testing.T) {
	type pkgExpectation struct {
		name    string
		version string
		purl    string
		license string
	}

	tests := []struct {
		file         string
		wantVersion  string
		wantPackages int
		wantRels     int
		wantRootPURL string
		wantTools    []string
		// wantTypes counts package PURLs by type ("" for none). wantDistros
		// counts them by distro qualifier. Both are checked when set.
		wantTypes   map[string]int
		wantDistros map[string]int
		wantPkgs    []pkgExpectation
	}{
		{
			file:         "waybill_alpine_cdx_1_6.cdx.json",
			wantVersion:  "CycloneDX-1.6",
			wantPackages: 21,
			wantRels:     6,
			wantRootPURL: "pkg:generic/alpine:3.20@0.0.0",
			wantTools:    []string{"Tool: waybill contributors waybill 0.20.0"},
			wantPkgs: []pkgExpectation{
				{
					name:    "alpine-baselayout-data",
					version: "3.6.5-r0",
					purl:    "pkg:apk/alpine/alpine-baselayout-data@3.6.5-r0?arch=aarch64&distro=alpine-3.20.10",
					license: "GPL-2.0-only AND GPL-2.0-only",
				},
				{
					name:    "alpine-keys",
					version: "2.4-r1",
					purl:    "pkg:apk/alpine/alpine-keys@2.4-r1?arch=aarch64&distro=alpine-3.20.10",
					license: "MIT AND MIT",
				},
				{
					name:    "apk-tools",
					version: "2.14.4-r1",
					purl:    "pkg:apk/alpine/apk-tools@2.14.4-r1?arch=aarch64&distro=alpine-3.20.10",
					license: "GPL-2.0-only AND GPL-2.0-only",
				},
			},
		},
		{
			file:         "waybill_alpine_spdx_2_3.spdx.json",
			wantVersion:  "SPDX-2.3",
			wantPackages: 16,
			wantRels:     15,
			wantRootPURL: "pkg:generic/alpine:3.20@0.0.0",
			wantTools: []string{
				"Tool: waybill-0.20.0",
				"Organization: waybill contributors",
				"Tool: waybill-0.20.0 source: image:alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc",
			},
			wantPkgs: []pkgExpectation{
				{
					name:    "alpine:3.20",
					version: "0.0.0",
					purl:    "pkg:generic/alpine:3.20@0.0.0",
					license: "NOASSERTION",
				},
				{
					name:    "alpine-keys",
					version: "2.4-r1",
					purl:    "pkg:apk/alpine/alpine-keys@2.4-r1?arch=aarch64&distro=alpine-3.20.10",
					license: "MIT",
				},
				{
					name:    "apk-tools",
					version: "2.14.4-r1",
					purl:    "pkg:apk/alpine/apk-tools@2.14.4-r1?arch=aarch64&distro=alpine-3.20.10",
					license: "GPL-2.0-only",
				},
			},
		},
		{
			file:         "waybill_alpine_spdx_3_0_1.spdx.json",
			wantVersion:  "SPDX-3.0.1",
			wantPackages: 22,
			wantRels:     21,
			wantRootPURL: "pkg:generic/alpine:3.20@0.0.0",
			wantTools:    []string{"Tool: waybill 0.20.0"},
			wantPkgs: []pkgExpectation{
				{
					name:    "alpine:3.20",
					version: "0.0.0",
					purl:    "pkg:generic/alpine:3.20@0.0.0",
					license: "NOASSERTION",
				},
				{
					name:    "busybox-binsh",
					version: "1.36.1-r31",
					purl:    "pkg:apk/alpine/busybox-binsh@1.36.1-r31?arch=aarch64&distro=alpine-3.20.10",
					license: "GPL-2.0-only",
				},
				{
					name:    "ca-certificates-bundle",
					version: "20260413-r0",
					purl:    "pkg:apk/alpine/ca-certificates-bundle@20260413-r0?arch=aarch64&distro=alpine-3.20.10",
					license: "MPL-2.0 AND MIT",
				},
			},
		},
		{
			file:         "syft_alpine_cdx_1_6.cdx.json",
			wantVersion:  "CycloneDX-1.6",
			wantPackages: 92,
			wantRels:     19,
			wantRootPURL: "",
			wantTools:    []string{"Tool: anchore syft 1.57.2"},
			wantPkgs: []pkgExpectation{
				{
					name:    "alpine-baselayout",
					version: "3.6.5-r0",
					purl:    "pkg:apk/alpine/alpine-baselayout@3.6.5-r0?arch=aarch64&distro=alpine-3.20.10",
					license: "GPL-2.0-only",
				},
				{
					name:    "alpine-keys",
					version: "2.4-r1",
					purl:    "pkg:apk/alpine/alpine-keys@2.4-r1?arch=aarch64&distro=alpine-3.20.10",
					license: "MIT",
				},
				{
					name:    "busybox",
					version: "1.36.1-r31",
					purl:    "pkg:apk/alpine/busybox@1.36.1-r31?arch=aarch64&distro=alpine-3.20.10",
					license: "GPL-2.0-only",
				},
			},
		},
		{
			file:         "trivy_alpine_cdx_1_7.cdx.json",
			wantVersion:  "CycloneDX-1.7",
			wantPackages: 15,
			wantRels:     24,
			wantRootPURL: "pkg:oci/alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc?arch=amd64&repository_url=index.docker.io%2Flibrary%2Falpine",
			wantTools:    []string{"Tool: Aqua Security Software Ltd. trivy 0.77.0"},
			wantPkgs: []pkgExpectation{
				{
					name:    "alpine",
					version: "3.20.10",
					purl:    "",
					license: "NOASSERTION",
				},
				{
					name:    "alpine-keys",
					version: "2.4-r1",
					purl:    "pkg:apk/alpine/alpine-keys@2.4-r1?arch=x86_64&distro=3.20.10",
					license: "MIT",
				},
				{
					name:    "apk-tools",
					version: "2.14.4-r1",
					purl:    "pkg:apk/alpine/apk-tools@2.14.4-r1?arch=x86_64&distro=3.20.10",
					license: "GPL-2.0-only",
				},
			},
		},
		{
			file:         "syft_debian_cdx_1_6.cdx.json",
			wantVersion:  "CycloneDX-1.6",
			wantPackages: 89,
			wantRels:     216,
			wantRootPURL: "",
			wantTools:    []string{"Tool: anchore syft 1.57.2"},
			wantTypes:    map[string]int{"": 1, "deb": 88},
			wantDistros:  map[string]int{"debian-12.15": 88},
			wantPkgs: []pkgExpectation{
				{name: "debian", version: "12.15", purl: "", license: "NOASSERTION"},
				{name: "libgmp10", version: "2:6.2.1+dfsg1-1.1", purl: "pkg:deb/debian/libgmp10@2%3A6.2.1%2Bdfsg1-1.1?arch=amd64&distro=debian-12.15&upstream=gmp", license: "GPL-2.0-only AND GPL-2.0-or-later AND GPL-3.0-only AND GPL-3.0-or-later AND LGPL-3.0-only AND LGPL-3.0-or-later"},
				{name: "zlib1g", version: "1:1.2.13.dfsg-1", purl: "pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1?arch=amd64&distro=debian-12.15&upstream=zlib", license: "Zlib"},
				{name: "tzdata", version: "2026f-0+deb12u1", purl: "pkg:deb/debian/tzdata@2026f-0%2Bdeb12u1?arch=all&distro=debian-12.15", license: "public-domain"},
			},
		},
		{
			file:         "trivy_debian_cdx_1_7.cdx.json",
			wantVersion:  "CycloneDX-1.7",
			wantPackages: 89,
			wantRels:     176,
			wantRootPURL: "pkg:oci/debian@sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f?arch=amd64&repository_url=index.docker.io%2Flibrary%2Fdebian",
			wantTools:    []string{"Tool: Aqua Security Software Ltd. trivy 0.77.0"},
			wantTypes:    map[string]int{"": 1, "deb": 88},
			wantDistros:  map[string]int{"debian-12.15": 88},
			wantPkgs: []pkgExpectation{
				{name: "debian", version: "12.15", purl: "", license: "NOASSERTION"},
				{name: "libgmp10", version: "2:6.2.1+dfsg1-1.1", purl: "pkg:deb/debian/libgmp10@6.2.1%2Bdfsg1-1.1?arch=amd64&distro=debian-12.15&epoch=2", license: "GPL-2.0-or-later AND LGPL-3.0-or-later AND GPL-3.0-or-later AND (GPL-3.0-or-later WITH Bison-exception) AND GPL-2.0-only AND GPL-3.0-only AND LGPL-3.0-only"},
				{name: "zlib1g", version: "1:1.2.13.dfsg-1", purl: "pkg:deb/debian/zlib1g@1.2.13.dfsg-1?arch=amd64&distro=debian-12.15&epoch=1", license: "Zlib"},
				{name: "libc6", version: "2.36-9+deb12u14", purl: "pkg:deb/debian/libc6@2.36-9%2Bdeb12u14?arch=amd64&distro=debian-12.15", license: "LGPL-2.1-only AND GPL-2.0-only"},
			},
		},
		{
			file:         "syft_ubi9_cdx_1_6.cdx.json",
			wantVersion:  "CycloneDX-1.6",
			wantPackages: 110,
			wantRels:     323,
			wantRootPURL: "",
			wantTools:    []string{"Tool: anchore syft 1.57.2"},
			wantTypes:    map[string]int{"": 1, "rpm": 109},
			wantDistros:  map[string]int{"rhel-9.9": 109},
			wantPkgs: []pkgExpectation{
				{name: "rhel", version: "9.9", purl: "", license: "NOASSERTION"},
				{name: "openssl-libs", version: "1:3.5.9-1.el9_9", purl: "pkg:rpm/redhat/openssl-libs@3.5.9-1.el9_9?arch=x86_64&distro=rhel-9.9&epoch=1&upstream=openssl-3.5.9-1.el9_9.src.rpm", license: "Apache-2.0"},
				{name: "shadow-utils", version: "2:4.9-17.el9", purl: "pkg:rpm/redhat/shadow-utils@4.9-17.el9?arch=x86_64&distro=rhel-9.9&epoch=2&upstream=shadow-utils-4.9-17.el9.src.rpm", license: "BSD and GPLv2+"},
				{name: "findutils", version: "1:4.8.0-7.el9", purl: "pkg:rpm/redhat/findutils@4.8.0-7.el9?arch=x86_64&distro=rhel-9.9&epoch=1&upstream=findutils-4.8.0-7.el9.src.rpm", license: "GPLv3+"},
			},
		},
		{
			file:         "trivy_ubi9_cdx_1_7.cdx.json",
			wantVersion:  "CycloneDX-1.7",
			wantPackages: 110,
			wantRels:     324,
			wantRootPURL: "pkg:oci/ubi9-minimal@sha256:ad46a275b07f104fed21342bb7c84928d966aaf1d3dd280e384f734b6db8ad8d?arch=amd64&repository_url=index.docker.io%2Fredhat%2Fubi9-minimal",
			wantTools:    []string{"Tool: Aqua Security Software Ltd. trivy 0.77.0"},
			wantTypes:    map[string]int{"": 1, "rpm": 109},
			wantDistros:  map[string]int{"redhat-9.9": 109},
			wantPkgs: []pkgExpectation{
				{name: "redhat", version: "9.9", purl: "", license: "NOASSERTION"},
				{name: "openssl-libs", version: "1:3.5.9-1.el9_9", purl: "pkg:rpm/redhat/openssl-libs@3.5.9-1.el9_9?arch=x86_64&distro=redhat-9.9&epoch=1", license: "Apache-2.0"},
				{name: "shadow-utils", version: "2:4.9-17.el9", purl: "pkg:rpm/redhat/shadow-utils@4.9-17.el9?arch=x86_64&distro=redhat-9.9&epoch=2", license: "BSD-3-Clause AND GPL-2.0-or-later"},
				{name: "findutils", version: "1:4.8.0-7.el9", purl: "pkg:rpm/redhat/findutils@4.8.0-7.el9?arch=x86_64&distro=redhat-9.9&epoch=1", license: "GPL-3.0-or-later"},
			},
		},
		{
			file:         "syft_whoami_cdx_1_6.cdx.json",
			wantVersion:  "CycloneDX-1.6",
			wantPackages: 3,
			wantRels:     2,
			wantRootPURL: "",
			wantTools:    []string{"Tool: anchore syft 1.57.2"},
			wantTypes:    map[string]int{"golang": 3},
			wantDistros:  map[string]int{},
			wantPkgs: []pkgExpectation{
				{name: "github.com/gorilla/websocket", version: "v1.5.3", purl: "pkg:golang/github.com/gorilla/websocket@v1.5.3", license: "NOASSERTION"},
				{name: "github.com/traefik/whoami", version: "v1.11.0", purl: "pkg:golang/github.com/traefik/whoami@v1.11.0", license: "NOASSERTION"},
				{name: "stdlib", version: "go1.24.1", purl: "pkg:golang/stdlib@1.24.1", license: "BSD-3-Clause"},
			},
		},
		{
			file:         "syft_whoami_spdx_2_3.spdx.json",
			wantVersion:  "SPDX-2.3",
			wantPackages: 4,
			wantRels:     5,
			wantRootPURL: "pkg:oci/docker.io%2Ftraefik%2Fwhoami@sha256%3A4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb?arch=amd64",
			wantTools:    []string{"Organization: Anchore, Inc", "Tool: syft-1.57.2"},
			wantTypes:    map[string]int{"golang": 3, "oci": 1},
			wantDistros:  map[string]int{},
			wantPkgs: []pkgExpectation{
				{name: "docker.io/traefik/whoami", version: "sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb", purl: "pkg:oci/docker.io%2Ftraefik%2Fwhoami@sha256%3A4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb?arch=amd64", license: "NOASSERTION"},
				{name: "github.com/gorilla/websocket", version: "v1.5.3", purl: "pkg:golang/github.com/gorilla/websocket@v1.5.3", license: "NOASSERTION"},
				{name: "github.com/traefik/whoami", version: "v1.11.0", purl: "pkg:golang/github.com/traefik/whoami@v1.11.0", license: "NOASSERTION"},
				{name: "stdlib", version: "go1.24.1", purl: "pkg:golang/stdlib@1.24.1", license: "BSD-3-Clause"},
			},
		},
		{
			file:         "trivy_whoami_cdx_1_7.cdx.json",
			wantVersion:  "CycloneDX-1.7",
			wantPackages: 4,
			wantRels:     3,
			wantRootPURL: "pkg:oci/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb?arch=amd64&repository_url=index.docker.io%2Ftraefik%2Fwhoami",
			wantTools:    []string{"Tool: Aqua Security Software Ltd. trivy 0.77.0"},
			wantTypes:    map[string]int{"": 1, "golang": 3},
			wantDistros:  map[string]int{},
			wantPkgs: []pkgExpectation{
				{name: "whoami", version: "", purl: "", license: "NOASSERTION"},
				{name: "github.com/gorilla/websocket", version: "v1.5.3", purl: "pkg:golang/github.com/gorilla/websocket@v1.5.3", license: "NOASSERTION"},
				{name: "github.com/traefik/whoami", version: "v1.11.0", purl: "pkg:golang/github.com/traefik/whoami@v1.11.0", license: "NOASSERTION"},
				{name: "stdlib", version: "v1.24.1", purl: "pkg:golang/stdlib@v1.24.1", license: "NOASSERTION"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			f, err := os.Open(filepath.Join("testdata", tc.file))
			if err != nil {
				t.Fatalf("open fixture %s: %v", tc.file, err)
			}
			defer f.Close()

			res, err := Parse(f, tc.file, "fixture-sha256")
			if err != nil {
				t.Fatalf("Parse(%s): %v", tc.file, err)
			}

			if res.SBOM.SPDXVersion != tc.wantVersion {
				t.Errorf("SPDXVersion = %q, want %q", res.SBOM.SPDXVersion, tc.wantVersion)
			}
			if len(res.Packages.PackageNames) != tc.wantPackages {
				t.Errorf("package count = %d, want %d", len(res.Packages.PackageNames), tc.wantPackages)
			}
			if len(res.Packages.RelSourceIndices) != tc.wantRels {
				t.Errorf("relationship count = %d, want %d", len(res.Packages.RelSourceIndices), tc.wantRels)
			}
			if res.SBOM.RootPURL != tc.wantRootPURL {
				t.Errorf("RootPURL = %q, want %q", res.SBOM.RootPURL, tc.wantRootPURL)
			}
			if !slices.Equal(res.SBOM.CreatorTools, tc.wantTools) {
				t.Errorf("CreatorTools = %#v, want %#v", res.SBOM.CreatorTools, tc.wantTools)
			}
			if tc.wantTypes != nil {
				if got := purlCounts(res.Packages.PackagePURLs, purlType); !maps.Equal(got, tc.wantTypes) {
					t.Errorf("PURL types = %v, want %v", got, tc.wantTypes)
				}
			}
			if tc.wantDistros != nil {
				if got := purlCounts(res.Packages.PackagePURLs, purlDistro); !maps.Equal(got, tc.wantDistros) {
					t.Errorf("distro qualifiers = %v, want %v", got, tc.wantDistros)
				}
			}

			for _, want := range tc.wantPkgs {
				idx := slices.Index(res.Packages.PackageNames, want.name)
				if idx < 0 {
					t.Errorf("missing expected package %q", want.name)
					continue
				}
				if res.Packages.PackageVersions[idx] != want.version {
					t.Errorf("%s version = %q, want %q", want.name, res.Packages.PackageVersions[idx], want.version)
				}
				if res.Packages.PackagePURLs[idx] != want.purl {
					t.Errorf("%s purl = %q, want %q", want.name, res.Packages.PackagePURLs[idx], want.purl)
				}
				if res.Packages.PackageLicenses[idx] != want.license {
					t.Errorf("%s license = %q, want %q", want.name, res.Packages.PackageLicenses[idx], want.license)
				}
			}
		})
	}
}

// purlCounts counts purls by key(purl), skipping purls whose key is "-".
func purlCounts(purls []string, key func(string) string) map[string]int {
	out := map[string]int{}
	for _, p := range purls {
		if k := key(p); k != "-" {
			out[k]++
		}
	}
	return out
}

// purlType returns the type of a PURL, or "" when there is none.
func purlType(p string) string {
	rest, ok := strings.CutPrefix(p, "pkg:")
	if !ok {
		return ""
	}
	typ, _, _ := strings.Cut(rest, "/")
	return typ
}

// purlDistro returns the distro qualifier of a PURL, or "-" when it has none.
func purlDistro(p string) string {
	_, rawQuery, _ := strings.Cut(p, "?")
	q, err := url.ParseQuery(rawQuery)
	if err != nil || !q.Has("distro") {
		return "-"
	}
	return q.Get("distro")
}

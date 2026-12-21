package sbom

import (
	"os"
	"path/filepath"
	"slices"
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
		wantPkgs     []pkgExpectation
	}{
		{
			file:         "waybill_alpine_cdx_1_6.cdx.json",
			wantVersion:  "CycloneDX-1.6",
			wantPackages: 14,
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
			wantPackages: 16,
			wantRels:     15,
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
			wantPackages: 15,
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
	}

	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			f, err := os.Open(filepath.Join("testdata", tc.file))
			if err != nil {
				t.Fatalf("open fixture %s: %v", tc.file, err)
			}
			defer f.Close()

			res, err := Parse(f, tc.file, "fixture-sha256", false)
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

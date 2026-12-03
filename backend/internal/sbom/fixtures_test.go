package sbom

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestParse_CycloneDX16AndSPDX301Fixtures(t *testing.T) {
	tests := []struct {
		file            string
		wantVersion     string
		wantMinPackages int
		wantRootPURL    string
		wantLicense     string
	}{
		{
			file:            "waybill_alpine_cdx_1_6.cdx.json",
			wantVersion:     "CycloneDX-1.6",
			wantMinPackages: 2,
			wantRootPURL:    "pkg:oci/alpine@sha256:0000000000000000000000000000000000000000000000000000000000000001?repository_url=index.docker.io/library/alpine&tag=3.20",
			wantLicense:     "MIT",
		},
		{
			file:            "waybill_alpine_spdx_2_3.spdx.json",
			wantVersion:     "SPDX-2.3",
			wantMinPackages: 2,
			wantRootPURL:    "pkg:oci/alpine@sha256:0000000000000000000000000000000000000000000000000000000000000001?repository_url=index.docker.io/library/alpine&tag=3.20",
			wantLicense:     "MIT",
		},
		{
			file:            "waybill_alpine_spdx_3_0_1.spdx.json",
			wantVersion:     "SPDX-3.0.1",
			wantMinPackages: 2,
			wantRootPURL:    "pkg:oci/alpine@sha256:0000000000000000000000000000000000000000000000000000000000000001",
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
			if len(res.Packages.PackageNames) < tc.wantMinPackages {
				t.Errorf("package count = %d, want >= %d", len(res.Packages.PackageNames), tc.wantMinPackages)
			}
			if tc.wantRootPURL != "" && res.SBOM.RootPURL != tc.wantRootPURL {
				t.Errorf("RootPURL = %q, want %q", res.SBOM.RootPURL, tc.wantRootPURL)
			}
			if tc.wantLicense != "" && !slices.Contains(res.Packages.PackageLicenses, tc.wantLicense) {
				t.Errorf("PackageLicenses = %v, want to contain %q", res.Packages.PackageLicenses, tc.wantLicense)
			}
		})
	}
}

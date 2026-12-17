package main

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/sbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestPlanCryptoPackageRepair(t *testing.T) {
	stored := models.SBOMPackages{
		PackageSPDXIDs:        []string{"a", "crypto", "b"},
		PackageNames:          []string{"alpha", "RSA", "beta"},
		PackageVersions:       []string{"1", "", "2"},
		PackagePURLs:          []string{"pkg:a", "", "pkg:b"},
		PackageLicenses:       []string{"MIT", "NOASSERTION", "Apache-2.0"},
		PackageLicenseSources: []string{"declared", "unknown", "resolved"},
		LicenseDiscrepancy:    []string{"", "", "GPL-2.0"},
		PackageDepths:         []uint16{1, 2, 3},
		Cluster:               "cluster",
		Namespace:             "namespace",
		Project:               "project",
	}

	parsed := models.SBOMPackages{
		PackageSPDXIDs:   []string{"b", "a"},
		PackageNames:     []string{"beta", "alpha"},
		PackageVersions:  []string{"2", "1"},
		PackagePURLs:     []string{"pkg:b", "pkg:a"},
		PackageDepths:    []uint16{1, 2},
		RelSourceIndices: []uint32{0},
		RelTargetIndices: []uint32{1},
		RelTypes:         []string{"DEPENDS_ON"},
		DirectIndices:    []uint32{0},
	}
	assets := []cbom.Asset{{Ref: "crypto", Name: "RSA"}}
	fixed, removed, err := planCryptoPackageRepair(stored, parsed, assets)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(removed, []int{1}) ||
		!reflect.DeepEqual(fixed.PackageLicenses, []string{"Apache-2.0", "MIT"}) ||
		!reflect.DeepEqual(fixed.PackageLicenseSources, []string{"resolved", "declared"}) ||
		!reflect.DeepEqual(fixed.LicenseDiscrepancy, []string{"GPL-2.0", ""}) ||
		!reflect.DeepEqual(fixed.PackageDepths, parsed.PackageDepths) ||
		!reflect.DeepEqual(fixed.RelSourceIndices, parsed.RelSourceIndices) ||
		fixed.Cluster != stored.Cluster || fixed.Namespace != stored.Namespace || fixed.Project != stored.Project {
		t.Fatalf("unexpected repair: %#v; removed %v", fixed, removed)
	}
	if stored.PackageLicenses[0] != "MIT" || stored.PackageSPDXIDs[0] != "a" {
		t.Fatal("repair mutated the original")
	}

	tests := []struct {
		name   string
		change func(*models.SBOMPackages, *models.SBOMPackages, *[]cbom.Asset)
		want   string
	}{
		{"missing asset ref cannot match referenced snapshot", func(_ *models.SBOMPackages, _ *models.SBOMPackages, a *[]cbom.Asset) { (*a)[0].Ref = "" }, "count differs"},
		{"missing stored ref without matching asset", func(s *models.SBOMPackages, _ *models.SBOMPackages, _ *[]cbom.Asset) { s.PackageSPDXIDs[1] = "" }, "count differs"},
		{"ambiguous unreferenced stored identity", func(s *models.SBOMPackages, _ *models.SBOMPackages, _ *[]cbom.Asset) {
			s.PackageSPDXIDs[0], s.PackageSPDXIDs[2] = "", ""
			s.PackageNames[2], s.PackageVersions[2], s.PackagePURLs[2] = "alpha", "1", "pkg:a"
		}, "ambiguous identity"},
		{"unreferenced asset count mismatch", func(s *models.SBOMPackages, _ *models.SBOMPackages, a *[]cbom.Asset) {
			s.PackageSPDXIDs[1] = ""
			*a = []cbom.Asset{{Name: "RSA"}, {Name: "RSA"}}
		}, "cannot be reconciled"},
		{"unreferenced software without stored match", func(_ *models.SBOMPackages, p *models.SBOMPackages, _ *[]cbom.Asset) {
			p.PackageSPDXIDs[0] = ""
		}, "differs from verified source or is ambiguous"},
		{"unreferenced software matched twice", func(s *models.SBOMPackages, p *models.SBOMPackages, _ *[]cbom.Asset) {
			s.PackageSPDXIDs[0] = ""
			p.PackageSPDXIDs[0], p.PackageSPDXIDs[1] = "", ""
			p.PackageNames[0], p.PackageVersions[0], p.PackagePURLs[0] = "alpha", "1", "pkg:a"
		}, "differs from verified source or is ambiguous"},
		{"duplicate asset ref", func(_ *models.SBOMPackages, _ *models.SBOMPackages, a *[]cbom.Asset) { *a = append(*a, (*a)[0]) }, "duplicate crypto"},
		{"duplicate stored ref", func(s *models.SBOMPackages, _ *models.SBOMPackages, _ *[]cbom.Asset) {
			s.PackageSPDXIDs[2] = s.PackageSPDXIDs[0]
		}, "duplicate stored"},
		{"duplicate software ref", func(_ *models.SBOMPackages, p *models.SBOMPackages, _ *[]cbom.Asset) {
			p.PackageSPDXIDs[1] = p.PackageSPDXIDs[0]
		}, "duplicate software"},
		{"conflicting name", func(_ *models.SBOMPackages, _ *models.SBOMPackages, a *[]cbom.Asset) { (*a)[0].Name = "ECC" }, "conflicting names"},
		{"nested software added", func(_ *models.SBOMPackages, p *models.SBOMPackages, _ *[]cbom.Asset) {
			p.PackageNames = append(p.PackageNames, "nested")
		}, "inconsistent arrays"},
		{"changed software version", func(_ *models.SBOMPackages, p *models.SBOMPackages, _ *[]cbom.Asset) { p.PackageVersions[0] = "3" }, "differs from verified source"},
		{"changed software PURL", func(_ *models.SBOMPackages, p *models.SBOMPackages, _ *[]cbom.Asset) {
			p.PackagePURLs[0] = "pkg:changed"
		}, "differs from verified source"},
		{"invalid optional array", func(s *models.SBOMPackages, _ *models.SBOMPackages, _ *[]cbom.Asset) { s.PackageDepths = []uint16{1} }, "optional package arrays"},
		{"invalid relationship", func(_ *models.SBOMPackages, p *models.SBOMPackages, _ *[]cbom.Asset) { p.RelTargetIndices[0] = 2 }, "out of bounds"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := stored
			s.PackageSPDXIDs = append([]string(nil), stored.PackageSPDXIDs...)
			s.PackageNames = append([]string(nil), stored.PackageNames...)
			s.PackageVersions = append([]string(nil), stored.PackageVersions...)
			s.PackagePURLs = append([]string(nil), stored.PackagePURLs...)
			p := parsed
			p.PackageSPDXIDs = append([]string(nil), parsed.PackageSPDXIDs...)
			p.PackageNames = append([]string(nil), parsed.PackageNames...)
			p.PackageVersions = append([]string(nil), parsed.PackageVersions...)
			p.PackagePURLs = append([]string(nil), parsed.PackagePURLs...)
			p.RelTargetIndices = append([]uint32(nil), parsed.RelTargetIndices...)
			a := append([]cbom.Asset(nil), assets...)
			tt.change(&s, &p, &a)
			_, _, err := planCryptoPackageRepair(s, p, a)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestPlanCryptoPackageRepairMatchesSoftwareWithoutBomRef(t *testing.T) {
	stored := models.SBOMPackages{
		PackageSPDXIDs:  []string{"", "rsa"},
		PackageNames:    []string{"legacy-lib", "RSA"},
		PackageVersions: []string{"1.2.3", ""},
		PackagePURLs:    []string{"pkg:generic/legacy-lib@1.2.3", ""},
		PackageLicenses: []string{"MIT", "NOASSERTION"},
	}
	parsed := models.SBOMPackages{
		PackageSPDXIDs:  []string{""},
		PackageNames:    []string{"legacy-lib"},
		PackageVersions: []string{"1.2.3"},
		PackagePURLs:    []string{"pkg:generic/legacy-lib@1.2.3"},
		PackageDepths:   []uint16{1},
	}
	fixed, removed, err := planCryptoPackageRepair(stored, parsed, []cbom.Asset{{Ref: "rsa", Name: "RSA"}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(removed, []int{1}) || !reflect.DeepEqual(fixed.PackageSPDXIDs, []string{""}) ||
		!reflect.DeepEqual(fixed.PackageLicenses, []string{"MIT"}) {
		t.Fatalf("fixed packages %#v, removed %v", fixed, removed)
	}
}

func TestPlanCryptoPackageRepairMatchesMissingAssetReferenceByUniqueName(t *testing.T) {
	stored := models.SBOMPackages{
		PackageSPDXIDs:  []string{"a", "", "b"},
		PackageNames:    []string{"alpha", "RSA", "beta"},
		PackageVersions: []string{"1", "", "2"},
		PackagePURLs:    []string{"pkg:a", "", "pkg:b"},
		PackageLicenses: []string{"MIT", "NOASSERTION", "Apache-2.0"},
	}
	parsed := models.SBOMPackages{
		PackageSPDXIDs:  []string{"b", "a"},
		PackageNames:    []string{"beta", "alpha"},
		PackageVersions: []string{"2", "1"},
		PackagePURLs:    []string{"pkg:b", "pkg:a"},
		PackageDepths:   []uint16{1, 2},
	}
	fixed, removed, err := planCryptoPackageRepair(stored, parsed, []cbom.Asset{{Name: "RSA"}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(removed, []int{1}) || !reflect.DeepEqual(fixed.PackageNames, parsed.PackageNames) {
		t.Fatalf("fixed packages %#v, removed %v", fixed, removed)
	}
}

func TestPlanCryptoPackageRepairFromCycloneDX(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","bom-ref":"root","name":"app"}},"components":[{"type":"library","bom-ref":"a","name":"alpha","version":"1","purl":"pkg:generic/alpha@1"},{"type":"cryptographic-asset","bom-ref":"rsa","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},{"type":"library","bom-ref":"b","name":"beta","version":"2","purl":"pkg:generic/beta@2"}],"dependencies":[{"ref":"root","dependsOn":["rsa"]},{"ref":"rsa","dependsOn":["a"]},{"ref":"a","dependsOn":["b"]}]}`)
	parsed, err := sbom.Parse(bytes.NewReader(raw), "fixture.json", "", false)
	if err != nil {
		t.Fatal(err)
	}
	stored := models.SBOMPackages{
		PackageSPDXIDs:  []string{"a", "rsa", "b"},
		PackageNames:    []string{"alpha", "RSA", "beta"},
		PackageVersions: []string{"1", "", "2"},
		PackagePURLs:    []string{"pkg:generic/alpha@1", "", "pkg:generic/beta@2"},
		PackageLicenses: []string{"resolved-a", "NOASSERTION", "resolved-b"},
	}
	fixed, removed, err := planCryptoPackageRepair(stored, parsed.Packages, parsed.CryptoAssets)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(removed, []int{1}) ||
		!reflect.DeepEqual(fixed.PackageLicenses, []string{"resolved-a", "resolved-b"}) ||
		!reflect.DeepEqual(fixed.PackageDepths, []uint16{2, 3}) ||
		!reflect.DeepEqual(fixed.RelSourceIndices, []uint32{0}) ||
		!reflect.DeepEqual(fixed.RelTargetIndices, []uint32{1}) {
		t.Fatalf("unexpected repair %#v, removed %v", fixed, removed)
	}
}

func TestPlanCryptoPackageRepairIsIdempotent(t *testing.T) {
	stored := models.SBOMPackages{
		PackageSPDXIDs: []string{"a"}, PackageNames: []string{"alpha"}, PackageVersions: []string{"1"},
		PackagePURLs: []string{"pkg:a"}, PackageLicenses: []string{"MIT"},
	}
	parsed := models.SBOMPackages{
		PackageSPDXIDs: []string{"a"}, PackageNames: []string{"alpha"}, PackageVersions: []string{"1"},
		PackagePURLs: []string{"pkg:a"}, PackageDepths: []uint16{1},
	}
	assets := []cbom.Asset{{Name: "examples-algorithm"}, {Name: "examples-algorithm"}}
	if _, removed, err := planCryptoPackageRepair(stored, parsed, assets); err != nil || len(removed) != 0 {
		t.Fatalf("second run: removed=%v err=%v", removed, err)
	}
}

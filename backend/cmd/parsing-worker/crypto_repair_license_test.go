package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestPlanCryptoLicenseRepair(t *testing.T) {
	packages := models.SBOMPackages{
		PackageNames:    []string{"RSA", "lib", "RSA", "other", "tmp.abcdef"},
		PackageLicenses: []string{"NOASSERTION", "MIT", "NOASSERTION", "NOASSERTION", "BSD"},
		PackagePURLs:    []string{"", "pkg:generic/lib@1", "", "", ""},
	}
	rows := []models.LicenseCompliance{
		{LicenseID: "NOASSERTION", Category: "unknown", PackageCount: 3, NonCompliantPackages: []string{"RSA", "RSA"}, ExemptedPackages: []string{"other"}, Cluster: "c", Project: "p"},
		{LicenseID: "MIT", Category: "permissive", PackageCount: 1},
	}
	changes, err := planCryptoLicenseRepair(packages, []int{0}, rows)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].PackageCount != 2 ||
		!reflect.DeepEqual(changes[0].NonCompliantPackages, []string{"RSA"}) ||
		!reflect.DeepEqual(changes[0].ExemptedPackages, []string{"other"}) ||
		changes[0].Cluster != "c" || changes[0].Project != "p" {
		t.Fatalf("unexpected changes: %#v", changes)
	}
	if len(rows[0].NonCompliantPackages) != 2 {
		t.Fatal("original compliance row was mutated")
	}
	changes, err = planCryptoLicenseRepair(packages, []int{1}, rows)
	if err != nil || len(changes) != 1 || changes[0].PackageCount != 0 {
		t.Fatalf("permissive last package: %#v %v", changes, err)
	}
	changes, err = planCryptoLicenseRepair(packages, []int{4}, rows)
	if err == nil {
		t.Fatalf("temporary package has ambiguous historical exclusion: %#v", changes)
	}
	ambiguous := packages
	ambiguous.PackageLicenses = append([]string(nil), packages.PackageLicenses...)
	ambiguous.PackageLicenses[4] = "NOASSERTION"
	if _, err := planCryptoLicenseRepair(ambiguous, []int{0}, rows); err == nil || !strings.Contains(err.Error(), "exclusions") {
		t.Fatalf("ambiguous retained exclusion accepted: %v", err)
	}

	tests := []struct {
		name string
		rows []models.LicenseCompliance
		want string
	}{
		{"missing", rows[1:], "missing compliance"},
		{"count mismatch", []models.LicenseCompliance{{LicenseID: "NOASSERTION", Category: "unknown", PackageCount: 4}}, "package count"},
		{"incomplete", []models.LicenseCompliance{{LicenseID: "NOASSERTION", Category: "unknown", PackageCount: 3, NonCompliantPackages: []string{"RSA"}}}, "incomplete"},
		{"unknown package", []models.LicenseCompliance{{LicenseID: "NOASSERTION", Category: "unknown", PackageCount: 3, NonCompliantPackages: []string{"wrong"}}}, "unrecognised"},
		{"ambiguous exception", []models.LicenseCompliance{{LicenseID: "NOASSERTION", Category: "unknown", PackageCount: 3, NonCompliantPackages: []string{"RSA"}, ExemptedPackages: []string{"RSA", "other"}}}, "ambiguous"},
		{"duplicate row", []models.LicenseCompliance{rows[0], rows[0]}, "duplicate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := planCryptoLicenseRepair(packages, []int{0}, tt.rows)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want %q", err, tt.want)
			}
		})
	}
}

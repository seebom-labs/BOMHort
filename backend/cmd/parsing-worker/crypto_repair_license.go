package main

import (
	"fmt"

	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// planCryptoLicenseRepair preserves the stored policy decision and exceptions.
// It refuses aggregates that cannot be reconciled with the package snapshot.
func planCryptoLicenseRepair(packages models.SBOMPackages, removed []int, rows []models.LicenseCompliance) ([]models.LicenseCompliance, error) {
	n := len(packages.PackageNames)
	if len(packages.PackageLicenses) != n || len(packages.PackagePURLs) != n {
		return nil, fmt.Errorf("package arrays have inconsistent lengths")
	}
	removedSet := make(map[int]bool, len(removed))
	for _, i := range removed {
		if i < 0 || i >= n || removedSet[i] {
			return nil, fmt.Errorf("invalid removed package index")
		}
		removedSet[i] = true
	}
	byLicense := make(map[string]models.LicenseCompliance, len(rows))
	for _, row := range rows {
		if _, ok := byLicense[row.LicenseID]; ok {
			return nil, fmt.Errorf("duplicate compliance row for license %q", row.LicenseID)
		}
		byLicense[row.LicenseID] = row
	}
	eligible := make(map[string]map[string]int)
	toRemove := make(map[string]map[string]int)
	skipped := make(map[string]bool)
	for i, name := range packages.PackageNames {
		lic := packages.PackageLicenses[i]
		if isFirstPartyPURL(packages.PackagePURLs[i]) || len(license.Check([]string{name}, []string{lic})) == 0 {
			if removedSet[i] {
				return nil, fmt.Errorf("removed package %q has an ambiguous historical license exclusion", name)
			}
			skipped[lic] = true
			continue
		}
		if eligible[lic] == nil {
			eligible[lic] = make(map[string]int)
		}
		eligible[lic][name]++
		if removedSet[i] {
			if toRemove[lic] == nil {
				toRemove[lic] = make(map[string]int)
			}
			toRemove[lic][name]++
		}
	}
	var changes []models.LicenseCompliance
	for lic, removedNames := range toRemove {
		if skipped[lic] {
			return nil, fmt.Errorf("license %q has ambiguous historical package exclusions", lic)
		}
		row, ok := byLicense[lic]
		if !ok {
			return nil, fmt.Errorf("missing compliance row for license %q", lic)
		}
		count := 0
		for _, amount := range eligible[lic] {
			count += amount
		}
		if uint64(count) != uint64(row.PackageCount) {
			return nil, fmt.Errorf("license %q package count does not match stored packages", lic)
		}
		tracked := make(map[string]int)
		nonCompliant := make(map[string]int)
		exempted := make(map[string]int)
		for _, name := range row.NonCompliantPackages {
			nonCompliant[name]++
			tracked[name]++
		}
		for _, name := range row.ExemptedPackages {
			exempted[name]++
			tracked[name]++
		}
		for name, amount := range tracked {
			if amount > eligible[lic][name] {
				return nil, fmt.Errorf("license %q contains unrecognised package %q", lic, name)
			}
		}
		if row.Category != string(license.CategoryPermissive) || len(tracked) > 0 {
			if len(tracked) != len(eligible[lic]) {
				return nil, fmt.Errorf("license %q package decisions are incomplete", lic)
			}
			for name, amount := range eligible[lic] {
				if tracked[name] != amount {
					return nil, fmt.Errorf("license %q package decisions are incomplete", lic)
				}
			}
		}
		for name, amount := range removedNames {
			if nonCompliant[name] > 0 && exempted[name] > 0 {
				return nil, fmt.Errorf("license %q has ambiguous exception decisions for %q", lic, name)
			}
			row.PackageCount -= uint32(amount)
		}
		row.NonCompliantPackages = removeLicenseNames(row.NonCompliantPackages, removedNames)
		row.ExemptedPackages = removeLicenseNames(row.ExemptedPackages, removedNames)
		changes = append(changes, row)
	}
	return changes, nil
}

func removeLicenseNames(names []string, removed map[string]int) []string {
	remaining := make(map[string]int, len(removed))
	for name, count := range removed {
		remaining[name] = count
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if remaining[name] > 0 {
			remaining[name]--
			continue
		}
		out = append(out, name)
	}
	return out
}

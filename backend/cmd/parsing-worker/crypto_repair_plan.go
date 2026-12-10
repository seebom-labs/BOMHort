package main

import (
	"fmt"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type repairPackageIdentity struct {
	name, version, purl string
}

// planCryptoPackageRepair only plans a rewrite when every stored package can
// be uniquely reconciled with the verified source and its corrected parse.
func planCryptoPackageRepair(stored, parsed models.SBOMPackages, assets []cbom.Asset) (models.SBOMPackages, []int, error) {
	n := len(stored.PackageNames)
	if len(stored.PackageSPDXIDs) != n || len(stored.PackageVersions) != n || len(stored.PackagePURLs) != n || len(stored.PackageLicenses) != n {
		return models.SBOMPackages{}, nil, fmt.Errorf("stored package arrays have inconsistent lengths")
	}
	for _, length := range []int{len(stored.PackageLicenseSources), len(stored.PackageDepths), len(stored.LicenseDiscrepancy)} {
		if length != 0 && length != n {
			return models.SBOMPackages{}, nil, fmt.Errorf("stored optional package arrays have inconsistent lengths")
		}
	}
	m := len(parsed.PackageNames)
	if len(parsed.PackageSPDXIDs) != m || len(parsed.PackageVersions) != m || len(parsed.PackagePURLs) != m || len(parsed.PackageDepths) != m ||
		len(parsed.RelSourceIndices) != len(parsed.RelTargetIndices) || len(parsed.RelSourceIndices) != len(parsed.RelTypes) {
		return models.SBOMPackages{}, nil, fmt.Errorf("corrected parse has inconsistent arrays")
	}
	assetRefs := make(map[string]string, len(assets))
	unreferencedAssets := make(map[string]int)
	for _, asset := range assets {
		if asset.Ref == "" {
			unreferencedAssets[asset.Name]++
			continue
		}
		if _, exists := assetRefs[asset.Ref]; exists {
			return models.SBOMPackages{}, nil, fmt.Errorf("duplicate crypto asset reference %q", asset.Ref)
		}
		assetRefs[asset.Ref] = asset.Name
	}
	storedIndices := make(map[string]int, n)
	unreferencedStored := make(map[repairPackageIdentity]int)
	unreferencedByName := make(map[string][]int)
	var removed []int
	for i, ref := range stored.PackageSPDXIDs {
		if ref == "" {
			key := repairPackageIdentity{stored.PackageNames[i], stored.PackageVersions[i], stored.PackagePURLs[i]}
			if _, exists := unreferencedStored[key]; exists {
				return models.SBOMPackages{}, nil, fmt.Errorf("unreferenced package %q has ambiguous identity", stored.PackageNames[i])
			}
			unreferencedStored[key] = i
			unreferencedByName[stored.PackageNames[i]] = append(unreferencedByName[stored.PackageNames[i]], i)
			continue
		}
		if _, exists := storedIndices[ref]; exists {
			return models.SBOMPackages{}, nil, fmt.Errorf("duplicate stored package reference %q", ref)
		}
		storedIndices[ref] = i
		if name, isAsset := assetRefs[ref]; isAsset {
			if stored.PackageNames[i] != name {
				return models.SBOMPackages{}, nil, fmt.Errorf("crypto reference %q has conflicting names", ref)
			}
			removed = append(removed, i)
		}
	}
	for name, count := range unreferencedAssets {
		indices := unreferencedByName[name]
		if len(indices) == 0 {
			continue // already repaired: no crypto row left to remove
		}
		if len(indices) != count {
			return models.SBOMPackages{}, nil, fmt.Errorf("unreferenced package %q cannot be reconciled with crypto assets", name)
		}
		removed = append(removed, indices...)
	}
	removedIndices := make(map[int]bool, len(removed))
	for _, index := range removed {
		removedIndices[index] = true
	}
	if n-len(removed) != m {
		return models.SBOMPackages{}, nil, fmt.Errorf("stored software package count differs from corrected parse")
	}
	fixed := stored
	fixed.PackageSPDXIDs = append([]string(nil), parsed.PackageSPDXIDs...)
	fixed.PackageNames = append([]string(nil), parsed.PackageNames...)
	fixed.PackageVersions = append([]string(nil), parsed.PackageVersions...)
	fixed.PackagePURLs = append([]string(nil), parsed.PackagePURLs...)
	fixed.PackageLicenses = make([]string, 0, m)
	fixed.PackageLicenseSources = nil
	fixed.LicenseDiscrepancy = nil
	seen := make(map[string]bool, m)
	matchedStored := make(map[int]bool, m)
	for i, ref := range parsed.PackageSPDXIDs {
		if ref == "" {
			key := repairPackageIdentity{parsed.PackageNames[i], parsed.PackageVersions[i], parsed.PackagePURLs[i]}
			j, ok := unreferencedStored[key]
			if !ok || matchedStored[j] || removedIndices[j] {
				return models.SBOMPackages{}, nil, fmt.Errorf("unreferenced software package %q differs from verified source or is ambiguous", parsed.PackageNames[i])
			}
			matchedStored[j] = true
			fixed.PackageLicenses = append(fixed.PackageLicenses, stored.PackageLicenses[j])
			if len(stored.PackageLicenseSources) != 0 {
				fixed.PackageLicenseSources = append(fixed.PackageLicenseSources, stored.PackageLicenseSources[j])
			}
			if len(stored.LicenseDiscrepancy) != 0 {
				fixed.LicenseDiscrepancy = append(fixed.LicenseDiscrepancy, stored.LicenseDiscrepancy[j])
			}
			continue
		}
		if seen[ref] {
			return models.SBOMPackages{}, nil, fmt.Errorf("corrected parse contains missing or duplicate software references")
		}
		seen[ref] = true
		if _, isAsset := assetRefs[ref]; isAsset {
			return models.SBOMPackages{}, nil, fmt.Errorf("reference %q identifies both software and crypto", ref)
		}
		j, ok := storedIndices[ref]
		if !ok || stored.PackageNames[j] != parsed.PackageNames[i] || stored.PackageVersions[j] != parsed.PackageVersions[i] || stored.PackagePURLs[j] != parsed.PackagePURLs[i] {
			return models.SBOMPackages{}, nil, fmt.Errorf("software package %q differs from verified source", ref)
		}
		matchedStored[j] = true
		fixed.PackageLicenses = append(fixed.PackageLicenses, stored.PackageLicenses[j])
		if len(stored.PackageLicenseSources) != 0 {
			fixed.PackageLicenseSources = append(fixed.PackageLicenseSources, stored.PackageLicenseSources[j])
		}
		if len(stored.LicenseDiscrepancy) != 0 {
			fixed.LicenseDiscrepancy = append(fixed.LicenseDiscrepancy, stored.LicenseDiscrepancy[j])
		}
	}
	if len(matchedStored)+len(removed) != n {
		return models.SBOMPackages{}, nil, fmt.Errorf("stored package snapshot contains entries that cannot be uniquely reconciled")
	}
	for i := range parsed.RelSourceIndices {
		if uint64(parsed.RelSourceIndices[i]) >= uint64(m) || uint64(parsed.RelTargetIndices[i]) >= uint64(m) {
			return models.SBOMPackages{}, nil, fmt.Errorf("corrected relationship is out of bounds")
		}
	}
	fixed.RelSourceIndices = append([]uint32(nil), parsed.RelSourceIndices...)
	fixed.RelTargetIndices = append([]uint32(nil), parsed.RelTargetIndices...)
	fixed.RelTypes = append([]string(nil), parsed.RelTypes...)
	fixed.PackageDepths = append([]uint16(nil), parsed.PackageDepths...)
	fixed.RootIndices = append([]uint32(nil), parsed.RootIndices...)
	fixed.DirectIndices = append([]uint32(nil), parsed.DirectIndices...)
	return fixed, removed, nil
}

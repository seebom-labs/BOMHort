package main

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/seebom-labs/bomhort/backend/internal/license"
)

// filterOSVPURLs returns the non-empty PURLs that should be sent to OSV/advisory
// lookups, excluding any package matched by an internal-components.json rule
// with vulnerability_lookup=false (the default). The second return value is the
// number of skipped internal PURLs.
func filterOSVPURLs(allPURLs []string, rules *license.InternalComponentIndex) ([]string, int) {
	out := make([]string, 0, len(allPURLs))
	skipped := 0
	for _, purl := range allPURLs {
		if purl == "" {
			continue
		}
		if rules != nil {
			if rule, ok := rules.Match(purl); ok && !rule.LookupVulnerabilities() {
				skipped++
				continue
			}
		}
		out = append(out, purl)
	}
	return out, skipped
}

// combineRecheckDigest derives a deterministic digest from both the exceptions
// digest and the internal-components digest so changes to either file trigger a
// retroactive license_recheck job.
func combineRecheckDigest(exceptionsDigest, internalDigest string) string {
	if internalDigest == "" {
		return exceptionsDigest
	}
	sum := sha256.Sum256([]byte(exceptionsDigest + "|internal|" + internalDigest))
	return hex.EncodeToString(sum[:])
}

// applyInternalRulesRetroactive re-labels stored package license/source arrays
// against rules and reports whether any package changed. Packages whose PURL
// matches a rule get the rule's license and SourceInternal.
func applyInternalRulesRetroactive(purls, licenses, sources []string, rules *license.InternalComponentIndex) ([]string, []string, bool) {
	if rules == nil || rules.Len() == 0 {
		return licenses, sources, false
	}
	outLics := append([]string(nil), licenses...)
	outSrcs := make([]string, len(licenses))
	copy(outSrcs, sources)

	changed := false
	for i := range outLics {
		if i >= len(purls) || purls[i] == "" {
			continue
		}
		if rule, ok := rules.Match(purls[i]); ok {
			wantLic := rule.EffectiveLicense()
			if outLics[i] != wantLic || outSrcs[i] != license.SourceInternal {
				outLics[i] = wantLic
				outSrcs[i] = license.SourceInternal
				changed = true
			}
		}
	}
	return outLics, outSrcs, changed
}

// Package integrity compares the checksum an SBOM records for a component
// with the checksums its package registry publishes for the same version
// (#516). Hashes are carried as "algo:hex" strings with a lowercase,
// dash-free algorithm name (sha512, sha384, sha256, sha1, md5).
package integrity

import "strings"

// Status is the outcome of comparing an SBOM hash with the registry's,
// stored in sbom_packages.package_integrity.
type Status string

const (
	// Verified: the registry publishes the SBOM's hash for this version.
	Verified Status = "verified"
	// Mismatch: the registry publishes a hash of the same algorithm and it differs.
	Mismatch Status = "mismatch"
	// Unverifiable: the SBOM has no hash, the registry has none, or they share no algorithm.
	Unverifiable Status = "unverifiable"
	// Unchecked: no lookup was made (ecosystem without a registry hash,
	// private package, check disabled, or rows ingested before #516).
	Unchecked Status = "unchecked"
)

// Hash is one checksum as a document states it.
type Hash struct {
	Algorithm string
	Value     string
}

// strength ranks the algorithms we compare; higher is preferred.
var strength = map[string]int{"md5": 1, "sha1": 2, "sha256": 3, "sha384": 4, "sha512": 5}

// Normalize returns the algorithm name in canonical form ("SHA-256" → "sha256").
func Normalize(algorithm string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(algorithm)), "-", "")
}

// Format renders a hash as "algo:hex", or "" when the algorithm is not one we compare.
func Format(h Hash) string {
	algo := Normalize(h.Algorithm)
	value := strings.ToLower(strings.TrimSpace(h.Value))
	if strength[algo] == 0 || value == "" {
		return ""
	}
	return algo + ":" + value
}

// Strongest returns the strongest comparable hash as "algo:hex", or "" when there is none.
func Strongest(hashes []Hash) string {
	best, bestRank := "", 0
	for _, h := range hashes {
		formatted := Format(h)
		if formatted == "" {
			continue
		}
		if rank := strength[Normalize(h.Algorithm)]; rank > bestRank {
			best, bestRank = formatted, rank
		}
	}
	return best
}

// Verify compares an SBOM hash with the registry's published hashes for the
// same version. A registry may publish several files per version (PyPI wheels
// and sdist); one match is enough. Never guesses: without a comparable pair
// the result is Unverifiable.
func Verify(sbomHash string, registry []string) Status {
	algo, value, ok := split(sbomHash)
	if !ok {
		return Unverifiable
	}
	sameAlgorithm := false
	for _, r := range registry {
		rAlgo, rValue, ok := split(r)
		if !ok || rAlgo != algo {
			continue
		}
		if rValue == value {
			return Verified
		}
		sameAlgorithm = true
	}
	if sameAlgorithm {
		return Mismatch
	}
	return Unverifiable
}

func split(h string) (algo, value string, ok bool) {
	algo, value, ok = strings.Cut(strings.ToLower(h), ":")
	return algo, value, ok && algo != "" && value != ""
}

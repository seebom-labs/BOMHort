package main

import (
	"context"
	"log"
	"slices"

	"github.com/seebom-labs/bomhort/backend/internal/clearlydefined"
	"github.com/seebom-labs/bomhort/backend/internal/integrity"
)

// hashChecker is implemented by registry resolvers that know the hashes a
// registry publishes for a package version (#516). handled is false for
// purls of other ecosystems; definite is false when the registry gave no
// answer, so the package stays unchecked rather than being guessed at.
type hashChecker interface {
	RegistryHashes(ctx context.Context, purl string) (hashes []string, handled, definite bool)
}

// hashCheckersFrom returns the enabled resolvers that can verify hashes.
func hashCheckersFrom(resolvers []registryResolver) []hashChecker {
	var out []hashChecker
	for _, rr := range resolvers {
		if hc, ok := rr.resolver.(hashChecker); ok {
			out = append(out, hc)
		}
	}
	return out
}

// checkPackageIntegrity compares each package's SBOM hash with the hashes its
// registry publishes and returns one integrity.Status per package. The
// product itself (roots), first-party and private packages are never sent to
// a registry and stay unchecked, as do packages of ecosystems no checker
// covers. A package whose SBOM states no hash is unverifiable.
func checkPackageIntegrity(ctx context.Context, checkers []hashChecker, purls, hashes []string, roots []uint32, privatePrefixes []string) []string {
	out := make([]string, len(purls))
	for i, purl := range purls {
		out[i] = string(packageIntegrity(ctx, checkers, purl, at(hashes, i), slices.Contains(roots, uint32(i)), privatePrefixes))
	}
	return out
}

func packageIntegrity(ctx context.Context, checkers []hashChecker, purl, sbomHash string, isRoot bool, privatePrefixes []string) integrity.Status {
	if purl == "" || isRoot || isFirstPartyPURL(purl) || clearlydefined.IsPrivatePackage(purl, privatePrefixes) {
		return integrity.Unchecked
	}
	if sbomHash == "" {
		return integrity.Unverifiable
	}
	for _, c := range checkers {
		registry, handled, definite := c.RegistryHashes(ctx, purl)
		if !handled {
			continue
		}
		if !definite {
			return integrity.Unchecked
		}
		return integrity.Verify(sbomHash, registry)
	}
	return integrity.Unchecked
}

func at(values []string, i int) string {
	if i < len(values) {
		return values[i]
	}
	return ""
}

func logIntegritySummary(statuses []string) {
	if n := countStatus(statuses, integrity.Mismatch); n > 0 {
		log.Printf("  ⚠️  %d packages do not match the hash their registry publishes", n)
	}
}

func countStatus(statuses []string, status integrity.Status) int {
	n := 0
	for _, s := range statuses {
		if s == string(status) {
			n++
		}
	}
	return n
}

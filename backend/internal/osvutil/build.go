package osvutil

import (
	"strings"
	"time"

	"github.com/goccy/go-json"
	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// Aliases returns the ids a finding is stored under besides its own: OSV's
// aliases, then the upstream records it is derived from. osv.dev's
// distribution records list their CVE only under upstream, and cve_id, KEV,
// EPSS and VEX matching all read the stored aliases (#882). Without upstream
// ids the aliases are returned unchanged.
func Aliases(entry osv.VulnEntry) []string {
	if len(entry.Upstream) == 0 {
		return entry.Aliases
	}
	seen := map[string]struct{}{strings.ToUpper(strings.TrimSpace(entry.ID)): {}}
	out := make([]string, 0, len(entry.Aliases)+len(entry.Upstream))
	for _, ids := range [][]string{entry.Aliases, entry.Upstream} {
		for _, id := range ids {
			id = strings.TrimSpace(id)
			k := strings.ToUpper(id)
			if _, dup := seen[k]; dup || id == "" {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}

// BuildVulnerability turns a hydrated OSV entry into the row both the parsing
// worker and the cve-refresher insert. Callers must only pass entries that
// hydration actually returned: a stub without severity/aliases would be
// deduplicated on (vuln_id, purl) forever and never repaired (#485).
func BuildVulnerability(entry osv.VulnEntry, sbomID uuid.UUID, sourceFile, purl string, depth uint16) models.Vulnerability {
	rawJSON, _ := json.Marshal(entry)
	cvssScore, cvssVector, cvssVersion := ExtractCVSS(entry)
	return models.Vulnerability{
		DiscoveredAt:     time.Now(),
		SBOMID:           sbomID,
		SourceFile:       sourceFile,
		PURL:             purl,
		VulnID:           entry.ID,
		Severity:         ClassifySeverity(entry),
		CVSSScore:        float32(cvssScore),
		CVSSVector:       cvssVector,
		CVSSVersion:      cvssVersion,
		Summary:          entry.Summary,
		Aliases:          Aliases(entry),
		CWEIDs:           ExtractCWEs(entry),
		AffectedVersions: ExtractAffectedVersions(entry),
		FixedVersion:     ExtractFixedVersion(entry),
		OSVJSON:          string(rawJSON),
		DependencyDepth:  depth,
	}
}

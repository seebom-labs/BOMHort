package osvutil

import (
	"regexp"
	"strings"
	"time"

	"github.com/goccy/go-json"
	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// cveNumber finds the CVE an id names, in a plain CVE id as well as in a
// distribution's own record id such as UBUNTU-CVE-2023-4527.
var cveNumber = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// UpstreamAliases returns the upstream ids of entry that name the same flaw:
// all of them plus the canonical CVE when they name exactly one CVE,
// otherwise none. osv.dev's
// distribution records list their CVE only under upstream (#882).
// DEBIAN-CVE-…, ALPINE-CVE-… and UBUNTU-CVE-… name their one CVE, and so
// does a DSA-… or RHSA-… fixing one flaw; such an advisory fixing several
// CVEs is not another name of any one of them, so a VEX statement or KEV
// listing for one CVE must not decide the whole advisory. The CVEs are
// counted from every id, not only from plain CVE ids: USN-6409-1 lists
// CVE-2023-4911 next to UBUNTU-CVE-2023-4527, which is a second CVE.
func UpstreamAliases(entry osv.VulnEntry) []string {
	cves := map[string]struct{}{}
	var cve string
	for _, id := range entry.Upstream {
		if number := cveNumber.FindString(strings.ToUpper(id)); number != "" {
			cves[number] = struct{}{}
			cve = number
		}
	}
	if len(cves) != 1 {
		return nil
	}
	out := make([]string, 0, len(entry.Upstream)+1)
	hasCVE := false
	for _, id := range entry.Upstream {
		if strings.EqualFold(strings.TrimSpace(id), cve) {
			id = cve
			hasCVE = true
		}
		out = append(out, id)
	}
	if !hasCVE {
		out = append(out, cve)
	}
	return out
}

// Aliases returns the ids a finding is stored under besides its own: OSV's
// aliases, then the upstream ids UpstreamAliases accepts. cve_id, KEV, EPSS
// and VEX matching all read the stored aliases. Without such upstream ids the
// aliases are returned unchanged.
func Aliases(entry osv.VulnEntry) []string {
	upstream := UpstreamAliases(entry)
	if len(upstream) == 0 {
		return entry.Aliases
	}
	seen := map[string]struct{}{strings.ToUpper(strings.TrimSpace(entry.ID)): {}}
	out := make([]string, 0, len(entry.Aliases)+len(upstream))
	for _, ids := range [][]string{entry.Aliases, upstream} {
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
	kind := models.FindingKindVulnerability
	if strings.HasPrefix(entry.ID, "MAL-") {
		kind = models.FindingKindMalicious
	}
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
		FindingKind:      kind,
	}
}

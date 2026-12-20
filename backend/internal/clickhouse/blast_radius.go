package clickhouse

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
	"github.com/seebom-labs/bomhort/backend/internal/osvutil"
	"github.com/seebom-labs/bomhort/backend/internal/purl"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

var distroVersionMarker = regexp.MustCompile(`(~|\+|:|-r\d+|\.el\d+|\.fc\d+)`)

// VersionConstraint is a parsed version filter (<, <=, or =).
type VersionConstraint struct {
	Raw     string
	Op      string
	Version string
}

// ParseVersionConstraint parses an optional version filter with <, <=, or =.
// A bare version is treated as =.
func ParseVersionConstraint(raw string) (VersionConstraint, error) {
	return ParseVersionConstraintWithPURL(raw, "")
}

// ParseVersionConstraintWithPURL parses a version filter and validates it
// against the comparator that MatchVersion will use for purlFilter.
func ParseVersionConstraintWithPURL(raw, purlFilter string) (VersionConstraint, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return VersionConstraint{}, nil
	}

	var op, ver string
	switch {
	case strings.HasPrefix(s, "<="):
		op, ver = "<=", strings.TrimSpace(s[2:])
	case strings.HasPrefix(s, "<"):
		op, ver = "<", strings.TrimSpace(s[1:])
	case strings.HasPrefix(s, "="):
		op, ver = "=", strings.TrimSpace(s[1:])
	case strings.HasPrefix(s, ">"), strings.HasPrefix(s, "!"), strings.HasPrefix(s, "~"), strings.HasPrefix(s, "^"):
		return VersionConstraint{}, fmt.Errorf("unsupported version operator in %q (allowed: <, <=, =)", raw)
	default:
		op, ver = "=", s
	}

	if ver == "" {
		return VersionConstraint{}, fmt.Errorf("missing version in constraint %q", raw)
	}
	if strings.ContainsAny(ver, " \t\r\n") {
		return VersionConstraint{}, fmt.Errorf("invalid version %q", ver)
	}
	var purlType string
	if p, ok := purl.Parse(purlFilter); ok {
		purlType = p.Type
	}
	if !isSupportedConstraintVersion(ver, purlType) {
		return VersionConstraint{}, fmt.Errorf("unrecognized version %q in constraint %q", ver, raw)
	}
	return VersionConstraint{Raw: s, Op: op, Version: ver}, nil
}

func isSupportedConstraintVersion(v, purlType string) bool {
	if !strings.ContainsAny(v, "0123456789") {
		return false
	}
	if purlType != "" {
		if cmp := advisory.ComparatorFor(purlType); cmp != nil {
			_, ok := cmp(v, v)
			return ok
		}
		_, ok := advisory.CompareSemver(v, v)
		return ok
	}
	if _, ok := advisory.CompareSemver(v, v); ok {
		return true
	}
	if !distroVersionMarker.MatchString(v) {
		return false
	}
	for _, typ := range []string{"apk", "deb", "rpm"} {
		if cmp := advisory.ComparatorFor(typ); cmp != nil {
			if _, ok := cmp(v, v); ok {
				return true
			}
		}
	}
	return false
}

func compareForPURL(pkgPURL string) advisory.CompareFunc {
	if p, ok := purl.Parse(pkgPURL); ok {
		if cmp := advisory.ComparatorFor(p.Type); cmp != nil {
			return cmp
		}
	}
	return advisory.CompareSemver
}

// MatchVersion reports whether pkgVersion satisfies c. An empty constraint
// matches everything. Incompatible version syntaxes return false for < and <=
// rather than guessing an order.
func (c VersionConstraint) MatchVersion(pkgVersion, pkgPURL string) bool {
	if c.Op == "" {
		return true
	}
	if pkgVersion == "" {
		return false
	}

	cmp := compareForPURL(pkgPURL)
	order, ok := cmp(pkgVersion, c.Version)
	if !ok {
		return c.Op == "=" && pkgVersion == c.Version
	}
	switch c.Op {
	case "<":
		return order < 0
	case "<=":
		return order <= 0
	case "=":
		return order == 0
	default:
		return false
	}
}

type blastRadiusOccurrence struct {
	projectKey string
	sbomID     string
	version    string
	purl       string
	depth      uint16
	ingestedAt time.Time
}

// QueryBlastRadius computes project impact, dependency depth classification,
// and known vulnerabilities for packageName (optionally filtered by purl and
// a version constraint). When allRows is true, pagination is skipped.
func (c *Client) QueryBlastRadius(
	ctx context.Context,
	packageName string,
	purlFilter string,
	constraint VersionConstraint,
	page, pageSize uint64,
	allRows bool,
) (*dto.BlastRadiusResponse, error) {
	if !allRows {
		if pageSize == 0 {
			pageSize = 50
		}
		if page == 0 {
			page = 1
		}
	}

	where := "has(package_names, ?) AND package_names[idx] = ?"
	args := []any{packageName, packageName}
	if purlFilter != "" {
		where += " AND if(idx <= length(package_purls), package_purls[idx], '') = ?"
		args = append(args, purlFilter)
	}

	rows, err := c.Conn.Query(ctx, `
		SELECT
			`+packageProjectKey+` AS project_key,
			toString(sbom_id) AS sbom_id,
			if(idx <= length(package_versions), package_versions[idx], '') AS dep_version,
			if(idx <= length(package_purls), package_purls[idx], '') AS dep_purl,
			if(idx <= length(package_depths), package_depths[idx], 65535) AS dep_depth,
			ingested_at
		FROM sbom_packages FINAL
		ARRAY JOIN arrayEnumerate(package_names) AS idx
		WHERE `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query blast radius occurrences: %w", err)
	}
	defer rows.Close()

	var occurrences []blastRadiusOccurrence
	for rows.Next() {
		var occ blastRadiusOccurrence
		if err := rows.Scan(&occ.projectKey, &occ.sbomID, &occ.version, &occ.purl, &occ.depth, &occ.ingestedAt); err != nil {
			return nil, fmt.Errorf("failed to scan blast radius row: %w", err)
		}
		occurrences = append(occurrences, occ)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}

	allProjects, projectPairs, affectedSBOMs, affectedPURLs, scopeDist := aggregateBlastRadius(occurrences, constraint)
	knownVulns, sevDist, vulnsByPair, err := c.queryBlastRadiusVulnerabilities(ctx, affectedSBOMs, affectedPURLs)
	if err != nil {
		return nil, err
	}

	for i := range allProjects {
		seen := make(map[string]struct{})
		for pair := range projectPairs[allProjects[i].ProjectName] {
			for _, id := range vulnsByPair[pair] {
				seen[id] = struct{}{}
			}
		}
		if len(seen) > 0 {
			ids := make([]string, 0, len(seen))
			for id := range seen {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			allProjects[i].KnownVulnerabilities = ids
		}
	}

	paged := allProjects
	if !allRows {
		start := (page - 1) * pageSize
		if start >= uint64(len(allProjects)) {
			paged = []dto.BlastRadiusProject{}
		} else {
			end := start + pageSize
			if end > uint64(len(allProjects)) {
				end = uint64(len(allProjects))
			}
			paged = allProjects[start:end]
		}
	}

	return &dto.BlastRadiusResponse{
		PackageName:           packageName,
		VersionConstraint:     constraint.Raw,
		TotalAffectedProjects: uint64(len(allProjects)),
		TotalAffectedSBOMs:    uint64(len(affectedSBOMs)),
		SeverityDistribution:  sevDist,
		ScopeDistribution:     scopeDist,
		KnownVulnerabilities:  knownVulns,
		Projects:              paged,
		Page:                  page,
		PageSize:              pageSize,
	}, nil
}

func preferOccurrence(occ, existing blastRadiusOccurrence) bool {
	if occ.depth != existing.depth {
		return occ.depth < existing.depth
	}
	if !occ.ingestedAt.Equal(existing.ingestedAt) {
		return occ.ingestedAt.After(existing.ingestedAt)
	}
	if occ.version != existing.version {
		cmp := compareForPURL(occ.purl)
		if order, ok := cmp(occ.version, existing.version); ok && order != 0 {
			return order > 0
		}
		return occ.version > existing.version
	}
	return occ.sbomID < existing.sbomID
}

func aggregateBlastRadius(
	occurrences []blastRadiusOccurrence,
	constraint VersionConstraint,
) ([]dto.BlastRadiusProject, map[string]map[string]struct{}, map[string]struct{}, map[string]struct{}, map[string]uint64) {
	bestByProject := make(map[string]blastRadiusOccurrence)
	projectPairs := make(map[string]map[string]struct{})
	affectedSBOMs := make(map[string]struct{})
	affectedPURLs := make(map[string]struct{})

	for _, occ := range occurrences {
		if !constraint.MatchVersion(occ.version, occ.purl) {
			continue
		}
		if occ.sbomID != "" {
			affectedSBOMs[occ.sbomID] = struct{}{}
		}
		if occ.purl != "" {
			affectedPURLs[occ.purl] = struct{}{}
		}
		if occ.sbomID != "" && occ.purl != "" {
			if projectPairs[occ.projectKey] == nil {
				projectPairs[occ.projectKey] = make(map[string]struct{})
			}
			projectPairs[occ.projectKey][occ.sbomID+"\x00"+occ.purl] = struct{}{}
		}
		existing, ok := bestByProject[occ.projectKey]
		if !ok || preferOccurrence(occ, existing) {
			bestByProject[occ.projectKey] = occ
		}
	}

	scopeDist := map[string]uint64{
		depgraph.ScopeRoot:       0,
		depgraph.ScopeDirect:     0,
		depgraph.ScopeTransitive: 0,
		depgraph.ScopeUnknown:    0,
	}
	projects := make([]dto.BlastRadiusProject, 0, len(bestByProject))
	for _, occ := range bestByProject {
		scope := depgraph.Scope(occ.depth)
		projects = append(projects, dto.BlastRadiusProject{
			ProjectName:     occ.projectKey,
			Version:         occ.version,
			SBOMID:          occ.sbomID,
			PURL:            occ.purl,
			DependencyScope: scope,
			DependencyDepth: occ.depth,
		})
		scopeDist[scope]++
	}
	sort.Slice(projects, func(i, j int) bool {
		return projects[i].ProjectName < projects[j].ProjectName
	})
	return projects, projectPairs, affectedSBOMs, affectedPURLs, scopeDist
}

const blastRadiusBatchSize = 500

func (c *Client) queryBlastRadiusVulnerabilities(
	ctx context.Context,
	sbomIDSet map[string]struct{},
	purlSet map[string]struct{},
) ([]dto.BlastRadiusVulnerability, dto.SeverityCounts, map[string][]string, error) {
	if len(sbomIDSet) == 0 || len(purlSet) == 0 {
		return []dto.BlastRadiusVulnerability{}, dto.SeverityCounts{}, map[string][]string{}, nil
	}

	sbomIDs := make([]uuid.UUID, 0, len(sbomIDSet))
	for s := range sbomIDSet {
		if id, err := uuid.Parse(s); err == nil {
			sbomIDs = append(sbomIDs, id)
		}
	}
	purls := make([]string, 0, len(purlSet))
	for p := range purlSet {
		purls = append(purls, p)
	}
	sort.Strings(purls)
	if len(sbomIDs) == 0 {
		return []dto.BlastRadiusVulnerability{}, dto.SeverityCounts{}, map[string][]string{}, nil
	}

	byID := make(map[string]dto.BlastRadiusVulnerability)
	pairVulns := make(map[string]map[string]struct{})
	for i := 0; i < len(sbomIDs); i += blastRadiusBatchSize {
		endS := i + blastRadiusBatchSize
		if endS > len(sbomIDs) {
			endS = len(sbomIDs)
		}
		idBatch := sbomIDs[i:endS]
		for j := 0; j < len(purls); j += blastRadiusBatchSize {
			endP := j + blastRadiusBatchSize
			if endP > len(purls) {
				endP = len(purls)
			}
			rows, err := c.Conn.Query(ctx, `
				SELECT toString(sbom_id), purl, vuln_id, severity, fixed_version, aliases
				FROM vulnerabilities FINAL
				WHERE sbom_id IN (?) AND purl IN (?)
			`, idBatch, purls[j:endP])
			if err != nil {
				return nil, dto.SeverityCounts{}, nil, fmt.Errorf("failed to query blast radius vulnerabilities: %w", err)
			}
			for rows.Next() {
				var sid, pkgPURL, vulnID, severity, fixed string
				var aliases []string
				if err := rows.Scan(&sid, &pkgPURL, &vulnID, &severity, &fixed, &aliases); err != nil {
					rows.Close()
					return nil, dto.SeverityCounts{}, nil, fmt.Errorf("failed to scan blast radius vulnerability: %w", err)
				}
				displayID := osvutil.CVEID(vulnID, aliases)
				if displayID == "" {
					displayID = vulnID
				}
				pairKey := sid + "\x00" + pkgPURL
				if pairVulns[pairKey] == nil {
					pairVulns[pairKey] = make(map[string]struct{})
				}
				pairVulns[pairKey][displayID] = struct{}{}

				sevUpper := strings.ToUpper(severity)
				existing, exists := byID[displayID]
				if !exists || severityRank(sevUpper) < severityRank(existing.Severity) {
					if fixed == "" && exists {
						fixed = existing.FixedIn
					}
					byID[displayID] = dto.BlastRadiusVulnerability{
						ID:       displayID,
						Severity: sevUpper,
						FixedIn:  fixed,
					}
				} else if existing.FixedIn == "" && fixed != "" {
					existing.FixedIn = fixed
					byID[displayID] = existing
				}
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return nil, dto.SeverityCounts{}, nil, fmt.Errorf("rows error: %w", err)
			}
			rows.Close()
		}
	}

	vulnsByPair := make(map[string][]string, len(pairVulns))
	for pairKey, set := range pairVulns {
		ids := make([]string, 0, len(set))
		for id := range set {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		vulnsByPair[pairKey] = ids
	}

	var sevDist dto.SeverityCounts
	vulns := make([]dto.BlastRadiusVulnerability, 0, len(byID))
	for _, v := range byID {
		vulns = append(vulns, v)
		sevDist.Add(v.Severity, 1)
	}
	sort.Slice(vulns, func(i, j int) bool {
		ri, rj := severityRank(vulns[i].Severity), severityRank(vulns[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return vulns[i].ID < vulns[j].ID
	})
	return vulns, sevDist, vulnsByPair, nil
}

func severityRank(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM", "MODERATE":
		return 2
	case "LOW":
		return 3
	default:
		return 4
	}
}

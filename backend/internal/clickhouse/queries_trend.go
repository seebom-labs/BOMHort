package clickhouse

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// Trend over time (#518): findings, VEX suppressions and license violations as
// a series per fleet scope (QueryTrend) and per project version
// (QueryProjectTrend). Nothing is stored for it. The queries read the
// ownership filtered rows with FINAL and return one aggregate row per SBOM;
// the time logic runs in Go, where it is table tested without a database.
//
// The two open questions on #518 are decided in one place each:
//
//   - Question 1, when a finding counts at time t: trendRequireDiscovered.
//   - Question 2, dashboard_stats_mv: these queries neither read nor change it.

// trendRequireDiscovered is question 1 of #518. true: a finding counts at t
// only when it was discovered before t, in the SBOM that was its project's
// latest version at t. false: every finding of that SBOM counts, including
// those the cve-refresher found after t.
const trendRequireDiscovered = true

// trendVersion is one SBOM in scope with its place in its project's version
// order. rank is 1 for the oldest version; the latest version at time t is the
// highest rank among the versions ingested before t. The order is latestKey,
// the same rule the project listing uses for "latest" (#494).
type trendVersion struct {
	id       string
	project  string
	version  string
	ingested time.Time
	rank     uint64
}

// trendCount is a group of n findings of one SBOM with the same severity,
// discovery day and suppression time. suppressedAt is zero when the finding
// is not suppressed by VEX.
type trendCount struct {
	severity     string
	discovered   time.Time
	suppressedAt time.Time
	n            uint64
}

// projectFinding is one finding of a project version with its current VEX
// state.
type projectFinding struct {
	vulnID     string
	purl       string
	severity   string
	suppressed bool
}

// trendVersionsSQL lists the SBOMs matching owner, ranked per project by
// latestKey. owner is an ownerPredicate ("" for the whole estate).
func trendVersionsSQL(owner string) string {
	where := ""
	if owner != "" {
		where = " WHERE " + owner
	}
	return `
		SELECT toString(s.sbom_id), s.project_name, s.document_version, s.ingested_at,
			row_number() OVER (PARTITION BY s.project_name ORDER BY ` + fmt.Sprintf(latestKey, "s") + `) AS version_rank
		FROM ` + projectSBOMs + ` AS s` + where
}

// trendWinningVEXSQL is the current VEX decision per finding of the SBOMs
// matching ownerWhere: the status of the newest statement (latest wins, #335),
// scope aware (#350), alias aware (#412), with product wide statements (#345).
// decided_at is when BOMHort ingested the winning statement.
//
// shortcut: suppression history is the current winning statement from its
// ingest time on. A finding whose status flipped more than once is counted by
// its current state. Revisit if the VEX history is stored.
func trendWinningVEXSQL(ownerWhere string) string {
	return `
		SELECT f.sbom_id AS w_sbom_id, f.vuln_id AS w_vuln_id, f.purl AS w_purl,
			argMax(x.status, x.vex_timestamp) AS w_status,
			argMax(x.ingested_at, x.vex_timestamp) AS w_decided_at
		FROM (
			SELECT DISTINCT sbom_id, vuln_id, purl,
				arrayJoin(arrayConcat([vuln_id], aliases)) AS match_id
			FROM vulnerabilities FINAL` + ownerWhere + `
		) AS f
		INNER JOIN (
			SELECT sbom_id, vuln_id, product_purl, status, vex_timestamp, ingested_at
			FROM vex_statements FINAL
			WHERE sbom_id != ''
		) AS x ON x.vuln_id = f.match_id AND x.sbom_id = toString(f.sbom_id)
		WHERE x.product_purl = f.purl OR x.product_purl = '*'
		GROUP BY f.sbom_id, f.vuln_id, f.purl`
}

// trendCountsSQL groups the findings of the SBOMs matching ownerWhere by SBOM,
// severity, discovery day and suppression time. Grouping by day is exact
// because every bucket bound is midnight UTC.
func trendCountsSQL(ownerWhere string) string {
	return `
		SELECT toString(v.sbom_id) AS c_sbom_id, v.severity AS c_severity,
			toDate(v.discovered_at, 'UTC') AS c_day,
			if(w.w_status = 'not_affected', w.w_decided_at, toDateTime(0, 'UTC')) AS c_suppressed_at,
			count() AS c_n
		FROM (
			SELECT sbom_id, vuln_id, purl, severity, discovered_at
			FROM vulnerabilities FINAL` + ownerWhere + `
		) AS v
		LEFT JOIN (` + trendWinningVEXSQL(ownerWhere) + `
		) AS w ON w.w_sbom_id = v.sbom_id AND w.w_vuln_id = v.vuln_id AND w.w_purl = v.purl
		GROUP BY c_sbom_id, c_severity, c_day, c_suppressed_at`
}

// trendFindingsSQL lists every finding of the SBOMs matching ownerWhere with
// its current VEX state.
func trendFindingsSQL(ownerWhere string) string {
	return `
		SELECT toString(v.sbom_id), v.vuln_id, v.purl, v.severity,
			toUInt8(w.w_status = 'not_affected')
		FROM (
			SELECT sbom_id, vuln_id, purl, severity
			FROM vulnerabilities FINAL` + ownerWhere + `
		) AS v
		LEFT JOIN (` + trendWinningVEXSQL(ownerWhere) + `
		) AS w ON w.w_sbom_id = v.sbom_id AND w.w_vuln_id = v.vuln_id AND w.w_purl = v.purl`
}

// trendViolationsSQL counts license violations per SBOM the way the project
// badge does: non compliant packages of copyleft and unapproved licenses, so
// a fully exempted package is not a violation.
func trendViolationsSQL(ownerWhere string) string {
	return `
		SELECT toString(sbom_id),
			toUInt64(sumIf(length(non_compliant_packages), category IN ('copyleft', 'unapproved')))
		FROM license_compliance FINAL` + ownerWhere + `
		GROUP BY sbom_id`
}

// trendPackagesSQL counts the packages of each SBOM matching ownerWhere.
func trendPackagesSQL(ownerWhere string) string {
	return `
		SELECT toString(sbom_id), toUInt64(sum(length(package_names)))
		FROM sbom_packages FINAL` + ownerWhere + `
		GROUP BY sbom_id`
}

// QueryTrend returns one point per bucket. starts are the bucket starts in
// ascending order, end is the end of the last bucket; every bound must be
// midnight UTC. f restricts the series to the SBOMs of its ownership scope.
func (c *Client) QueryTrend(ctx context.Context, f VulnFilter, starts []time.Time, end time.Time) ([]dto.TrendPoint, error) {
	owner, args := ownerPredicate(f, false)
	ownerWhere := ""
	if owner != "" {
		ownerWhere = " WHERE " + owner
	}

	versions, err := c.trendVersions(ctx, owner, args)
	if err != nil {
		return nil, err
	}

	counts := make(map[string][]trendCount)
	rows, err := c.Conn.Query(ctx, trendCountsSQL(ownerWhere), append(append([]any{}, args...), args...)...)
	if err != nil {
		return nil, fmt.Errorf("failed to query trend findings: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var tc trendCount
		if err := rows.Scan(&id, &tc.severity, &tc.discovered, &tc.suppressedAt, &tc.n); err != nil {
			return nil, fmt.Errorf("failed to scan trend findings: %w", err)
		}
		// The query sends DateTime 0 (1970-01-01) for "not suppressed".
		if tc.suppressedAt.Unix() == 0 {
			tc.suppressedAt = time.Time{}
		}
		counts[id] = append(counts[id], tc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read trend findings: %w", err)
	}

	violations, err := c.trendPerSBOM(ctx, trendViolationsSQL(ownerWhere), args, "license violations")
	if err != nil {
		return nil, err
	}
	return buildTrendPoints(versions, counts, violations, starts, end), nil
}

// QueryProjectTrend returns one point per version of the project, oldest
// first. It returns ErrSBOMNotFound when the project has no SBOM.
func (c *Client) QueryProjectTrend(ctx context.Context, name string) (*dto.ProjectTrend, error) {
	owner, args := ownerPredicate(VulnFilter{Projects: []string{name}}, false)
	ownerWhere := " WHERE " + owner

	versions, err := c.trendVersions(ctx, owner, args)
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		return nil, ErrSBOMNotFound
	}

	findings := make(map[string][]projectFinding)
	rows, err := c.Conn.Query(ctx, trendFindingsSQL(ownerWhere), append(append([]any{}, args...), args...)...)
	if err != nil {
		return nil, fmt.Errorf("failed to query project trend findings: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var pf projectFinding
		var suppressed uint8
		if err := rows.Scan(&id, &pf.vulnID, &pf.purl, &pf.severity, &suppressed); err != nil {
			return nil, fmt.Errorf("failed to scan project trend findings: %w", err)
		}
		pf.suppressed = suppressed == 1
		findings[id] = append(findings[id], pf)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read project trend findings: %w", err)
	}

	packages, err := c.trendPerSBOM(ctx, trendPackagesSQL(ownerWhere), args, "packages")
	if err != nil {
		return nil, err
	}
	violations, err := c.trendPerSBOM(ctx, trendViolationsSQL(ownerWhere), args, "license violations")
	if err != nil {
		return nil, err
	}
	return &dto.ProjectTrend{
		Project: name,
		Points:  buildProjectTrend(versions, findings, packages, violations),
	}, nil
}

func (c *Client) trendVersions(ctx context.Context, owner string, args []any) ([]trendVersion, error) {
	rows, err := c.Conn.Query(ctx, trendVersionsSQL(owner), args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query trend versions: %w", err)
	}
	defer rows.Close()
	var versions []trendVersion
	for rows.Next() {
		var v trendVersion
		if err := rows.Scan(&v.id, &v.project, &v.version, &v.ingested, &v.rank); err != nil {
			return nil, fmt.Errorf("failed to scan trend versions: %w", err)
		}
		versions = append(versions, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read trend versions: %w", err)
	}
	return versions, nil
}

// trendPerSBOM runs a query returning (sbom_id, value) rows into a map.
func (c *Client) trendPerSBOM(ctx context.Context, query string, args []any, what string) (map[string]uint64, error) {
	rows, err := c.Conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query trend %s: %w", what, err)
	}
	defer rows.Close()
	out := make(map[string]uint64)
	for rows.Next() {
		var id string
		var n uint64
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("failed to scan trend %s: %w", what, err)
		}
		out[id] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read trend %s: %w", what, err)
	}
	return out, nil
}

// buildTrendPoints evaluates every bucket at its end. For each project the
// latest version at the end is the highest ranked version ingested before it;
// its findings count when trendRequireDiscovered allows it, and are
// suppressed when the winning VEX statement was ingested before the end.
func buildTrendPoints(versions []trendVersion, counts map[string][]trendCount, violations map[string]uint64, starts []time.Time, end time.Time) []dto.TrendPoint {
	byProject := make(map[string][]trendVersion)
	for _, v := range versions {
		byProject[v.project] = append(byProject[v.project], v)
	}
	type cursor struct {
		versions []trendVersion
		next     int
		latest   *trendVersion
	}
	cursors := make([]*cursor, 0, len(byProject))
	for _, vs := range byProject {
		sort.Slice(vs, func(i, j int) bool { return vs[i].ingested.Before(vs[j].ingested) })
		cursors = append(cursors, &cursor{versions: vs})
	}

	points := make([]dto.TrendPoint, 0, len(starts))
	for i, start := range starts {
		bucketEnd := end
		if i+1 < len(starts) {
			bucketEnd = starts[i+1]
		}
		p := dto.TrendPoint{
			Start: start.UTC().Format(time.RFC3339),
			End:   bucketEnd.UTC().Format(time.RFC3339),
		}
		for _, cur := range cursors {
			for cur.next < len(cur.versions) && cur.versions[cur.next].ingested.Before(bucketEnd) {
				v := &cur.versions[cur.next]
				if !v.ingested.Before(start) {
					p.SBOMsIngested++
				}
				if cur.latest == nil || v.rank > cur.latest.rank {
					cur.latest = v
				}
				cur.next++
			}
			if cur.latest == nil {
				continue
			}
			for _, tc := range counts[cur.latest.id] {
				if trendRequireDiscovered && !tc.discovered.Before(bucketEnd) {
					continue
				}
				if !tc.suppressedAt.IsZero() && tc.suppressedAt.Before(bucketEnd) {
					p.SuppressedByVEX += tc.n
					continue
				}
				p.Findings.Add(tc.severity, tc.n)
			}
			p.LicenseViolations += violations[cur.latest.id]
		}
		points = append(points, p)
	}
	return points
}

// buildProjectTrend turns the versions of one project into points ordered by
// rank, oldest first. New and fixed compare the open findings of a version
// with those of the version before it, keyed by vulnerability and package.
func buildProjectTrend(versions []trendVersion, findings map[string][]projectFinding, packages, violations map[string]uint64) []dto.ProjectTrendPoint {
	sorted := append([]trendVersion(nil), versions...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].rank < sorted[j].rank })

	points := make([]dto.ProjectTrendPoint, 0, len(sorted))
	var prev map[string]struct{}
	for _, v := range sorted {
		p := dto.ProjectTrendPoint{
			SBOMID:            v.id,
			Version:           v.version,
			IngestedAt:        v.ingested.UTC().Format(time.RFC3339),
			Packages:          packages[v.id],
			LicenseViolations: violations[v.id],
		}
		open := make(map[string]struct{})
		for _, f := range findings[v.id] {
			if f.suppressed {
				p.SuppressedByVEX++
				continue
			}
			p.Findings.Add(f.severity, 1)
			open[f.vulnID+"|"+purlWithoutVersion(f.purl)] = struct{}{}
		}
		if prev != nil {
			for k := range open {
				if _, ok := prev[k]; !ok {
					p.New++
				}
			}
			for k := range prev {
				if _, ok := open[k]; !ok {
					p.Fixed++
				}
			}
		}
		prev = open
		points = append(points, p)
	}
	return points
}

// purlWithoutVersion strips the version, qualifiers and subpath from a
// package URL, so the same vulnerability in an upgraded package is the same
// finding. pkg:npm/@scope/name@1.0.0?x=y becomes pkg:npm/@scope/name.
func purlWithoutVersion(purl string) string {
	if i := strings.IndexAny(purl, "?#"); i >= 0 {
		purl = purl[:i]
	}
	if i := strings.LastIndexByte(purl, '@'); i > strings.LastIndexByte(purl, '/') {
		purl = purl[:i]
	}
	return purl
}

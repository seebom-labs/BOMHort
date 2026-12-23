package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
	"github.com/seebom-labs/bomhort/backend/internal/remediation"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// QueryDashboardStats fetches aggregated dashboard statistics.
func (c *Client) QueryDashboardStats(ctx context.Context, f VulnFilter) (*dto.DashboardStats, error) {
	// Every count below is restricted to the SBOMs matching f (#459); a zero
	// filter adds no WHERE, so the unscoped dashboard is unchanged.
	w, args := ownerWhere(f, false)
	vw, vargs := ownerWhere(f, true)
	stats := &dto.DashboardStats{
		LicenseBreakdown: make(map[string]uint64),
	}

	// Total SBOMs
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM sboms FINAL"+w, args...).Scan(&stats.TotalSBOMs); err != nil {
		return nil, fmt.Errorf("failed to query total sboms: %w", err)
	}

	// Total Packages (sum of array lengths)
	if err := c.Conn.QueryRow(ctx,
		"SELECT sum(length(package_names)) FROM sbom_packages FINAL"+w, args...).Scan(&stats.TotalPackages); err != nil {
		return nil, fmt.Errorf("failed to query total packages: %w", err)
	}

	// Vulnerability counts by severity
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM vulnerabilities FINAL"+w, args...).Scan(&stats.TotalVulnerabilities); err != nil {
		return nil, fmt.Errorf("failed to query total vulnerabilities: %w", err)
	}

	rows, err := c.Conn.Query(ctx,
		"SELECT severity, "+scopeExpr("dependency_depth")+" AS scope, count() FROM vulnerabilities FINAL"+w+" GROUP BY severity, scope", args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query severity breakdown: %w", err)
	}
	stats.ScopeBreakdown, err = scanSeverityScopes(rows, new(uint64), &stats.CriticalVulns, &stats.HighVulns, &stats.MediumVulns, &stats.LowVulns)
	if err != nil {
		return nil, err
	}

	// License breakdown
	licRows, err := c.Conn.Query(ctx,
		"SELECT category, sum(package_count) AS cnt FROM license_compliance FINAL"+w+" GROUP BY category", args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query license breakdown: %w", err)
	}
	defer licRows.Close()

	for licRows.Next() {
		var category string
		var cnt uint64
		if err := licRows.Scan(&category, &cnt); err != nil {
			return nil, fmt.Errorf("failed to scan license row: %w", err)
		}
		stats.LicenseBreakdown[category] = cnt
	}

	// Count exempted packages (packages covered by blanket or per-package exceptions).
	if err := c.Conn.QueryRow(ctx,
		"SELECT sum(length(exempted_packages)) FROM license_compliance FINAL"+w, args...).Scan(&stats.ExemptedPackages); err != nil {
		return nil, fmt.Errorf("failed to count exempted packages: %w", err)
	}

	// Subtract exempted from copyleft so the dashboard shows the real violation count.
	if stats.LicenseBreakdown["copyleft"] > stats.ExemptedPackages {
		stats.LicenseBreakdown["copyleft"] -= stats.ExemptedPackages
	} else {
		stats.LicenseBreakdown["copyleft"] = 0
	}

	// VEX: count suppressed vulnerabilities (not_affected) and total statements.
	if err := c.Conn.QueryRow(ctx,
		"SELECT count() FROM vex_statements FINAL"+vw, vargs...).Scan(&stats.TotalVEXStatements); err != nil {
		return nil, fmt.Errorf("failed to count vex statements: %w", err)
	}

	// Scope-aware (#350): a statement only suppresses a finding in the SBOM
	// it is scoped to; there is no global/fleet-wide VEX scope.
	//
	// Deliberately a JOIN rather than WHERE EXISTS (...v.vuln_id...): ClickHouse
	// rejects a correlated subquery referencing an outer column ("Resolve
	// identifier from parent scope only supported for constants and CTE",
	// UNSUPPORTED_METHOD), so the EXISTS form errored on every single call - and
	// with the error discarded the dashboard reported 0 suppressed findings
	// forever. The error is returned now instead of silently yielding a wrong 0.
	//
	// Counted per (sbom_id, vuln_id, purl), not per (vuln_id, purl):
	// total_vulnerabilities counts one row per SBOM, so a statement scoped to one
	// SBOM must subtract exactly that SBOM's finding, or effective_vulnerabilities
	// drifts. Latest-wins (#335) is applied before the not_affected test: a newer
	// "affected" statement un-suppresses the finding.
	//
	// The purl match accepts '*' (models.VEXProductWide) alongside an exact
	// match: a statement naming a product with no subcomponents covers every
	// component of it. The match therefore has to be a WHERE predicate rather
	// than a JOIN key — and the argMax runs *after* it, so a product-wide and a
	// component-scoped statement for the same finding compete on timestamp like
	// any other pair.
	var suppressedByVEX uint64
	if err := c.Conn.QueryRow(ctx, `
		SELECT count()
		FROM (
			SELECT
				v.sbom_id AS sbom_id, v.vuln_id AS vuln_id, v.purl AS purl,
				argMax(vx.status, vx.vex_timestamp) AS winning_status
			FROM (
				SELECT sbom_id, vuln_id, purl,
					arrayJoin(arrayConcat([vuln_id], aliases)) AS match_id
				FROM vulnerabilities FINAL`+w+`
			) AS v
			INNER JOIN (
				SELECT sbom_id, vuln_id, product_purl, status, vex_timestamp
				FROM vex_statements FINAL
				WHERE sbom_id != ''
			) AS vx ON vx.vuln_id = v.match_id
				AND vx.sbom_id = toString(v.sbom_id)
			WHERE vx.product_purl = v.purl OR vx.product_purl = '*'
			GROUP BY v.sbom_id, v.vuln_id, v.purl
		)
		WHERE winning_status = 'not_affected'
	`, args...).Scan(&suppressedByVEX); err != nil {
		return nil, fmt.Errorf("failed to count vex-suppressed vulnerabilities: %w", err)
	}

	stats.SuppressedByVEX = suppressedByVEX
	if stats.TotalVulnerabilities >= suppressedByVEX {
		stats.EffectiveVulnerabilities = stats.TotalVulnerabilities - suppressedByVEX
	} else {
		stats.EffectiveVulnerabilities = stats.TotalVulnerabilities
	}

	overdue, due7d, err := c.queryRemediationCounts(ctx, w, args)
	if err != nil {
		return nil, err
	}
	stats.OverdueCount = overdue
	stats.DueWithin7DCount = due7d

	// Last CVE refresh info.
	lastRefresh, err := c.QueryLastRefreshTime(ctx)
	if err != nil {
		return nil, err
	}
	if !lastRefresh.IsZero() {
		stats.LastCVERefresh = lastRefresh.Format(time.RFC3339)
		// Count vulns found in the most recent refresh.
		if err := c.Conn.QueryRow(ctx, `
			SELECT ifNull(new_vulns_found, 0)
			FROM cve_refresh_log
			WHERE status = 'completed'
			ORDER BY finished_at DESC
			LIMIT 1
		`).Scan(&stats.NewVulnsSinceRefresh); err != nil && !isNoRows(err) {
			return nil, fmt.Errorf("failed to query last refresh: %w", err)
		}
	}

	// Archived repos that something in the corpus actually depends on. Counting
	// github_repo_metadata directly would report cache entries whose packages
	// are long gone, so the banner would offer a list that renders empty.
	if archived, err := c.QueryArchivedReposInUse(ctx); err == nil {
		stats.ArchivedReposCount = archived
	}

	// Low quality SBOMs and average score (#537). avgOrNull, not avg: avg over
	// no rows (an empty instance, a filter matching no SBOM) is NaN rather than
	// NULL, so ifNull never applied, and encoding/json cannot encode NaN.
	if err := c.Conn.QueryRow(ctx, "SELECT countIf(quality_score < 60), round(ifNull(avgOrNull(quality_score), 0), 1) FROM sboms FINAL"+w, args...).Scan(&stats.LowQualitySBOMs, &stats.AverageQualityScore); err != nil {
		return nil, fmt.Errorf("failed to query quality stats: %w", err)
	}

	// KEV-listed findings count (#410).
	if err := c.Conn.QueryRow(ctx,
		"SELECT countIf("+kevPredicate+") FROM vulnerabilities FINAL"+w, args...).Scan(&stats.KEVCount); err != nil {
		return nil, fmt.Errorf("failed to count KEV findings: %w", err)
	}

	// Origin breakdown (#455): how many SBOMs were produced under each
	// provenance class. Scoped by the same filter as total_sboms, so the
	// breakdown adds up to the SBOMs the rest of the response counts.
	stats.OriginBreakdown = make(map[string]uint64)
	originRows, err := c.Conn.Query(ctx,
		"SELECT origin, count() AS cnt FROM sboms FINAL"+w+" GROUP BY origin HAVING origin != ''", args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query origin breakdown: %w", err)
	}
	defer originRows.Close()
	for originRows.Next() {
		var o string
		var cnt uint64
		if err := originRows.Scan(&o, &cnt); err != nil {
			return nil, fmt.Errorf("failed to scan origin row: %w", err)
		}
		stats.OriginBreakdown[o] = cnt
	}
	if err := originRows.Err(); err != nil {
		return nil, fmt.Errorf("origin breakdown rows: %w", err)
	}

	return stats, nil
}

// QuerySBOMs fetches a paginated list of SBOMs with package and vulnerability counts.
//
// search, when non-empty, matches document_name or source_file (substring,
// case-insensitive). project (#398), when non-empty, restricts the list to
// the SBOMs that resolve to that project through projectKeyExpr — the same
// rule the project listing and project page use, so "the SBOMs of
// kubernetes" is eleven documents and not every path containing the word.
// origin (#455), when non-empty, restricts to SBOMs produced with that origin class.
// cluster, workloadKind, workloadName, workloadUID filter by runtime ownership/workload identity (#458).
// minQuality (#537), when > 0, restricts the list to SBOMs with quality_score >= minQuality.
// The filters compose.
func (c *Client) QuerySBOMs(ctx context.Context, page, pageSize uint64, search, project, cluster, origin, workloadKind, workloadName, workloadUID string, minQuality uint8) (*dto.PaginatedResponse[dto.SBOMListItem], error) {
	return c.querySBOMs(ctx, page, pageSize, search, project, cluster, origin, workloadKind, workloadName, workloadUID, minQuality, "", "")
}

// QuerySBOMsByImage adds digest and image-reference prefix filters to the
// regular SBOM listing filters.
func (c *Client) QuerySBOMsByImage(ctx context.Context, page, pageSize uint64, search, project, cluster, origin, workloadKind, workloadName, workloadUID string, minQuality uint8, digest, imagePrefix string) (*dto.PaginatedResponse[dto.SBOMListItem], error) {
	return c.querySBOMs(ctx, page, pageSize, search, project, cluster, origin, workloadKind, workloadName, workloadUID, minQuality, digest, imagePrefix)
}

func (c *Client) querySBOMs(ctx context.Context, page, pageSize uint64, search, project, cluster, origin, workloadKind, workloadName, workloadUID string, minQuality uint8, digest, imagePrefix string) (*dto.PaginatedResponse[dto.SBOMListItem], error) {
	if page == 0 {
		page = 1
	}
	offset := (page - 1) * pageSize

	// Build WHERE clause. The project predicate uses the derived key rather
	// than the raw column so rows that predate ownership config (project =
	// '') are still found under the name the listing shows for them.
	var conds []string
	var whereArgs []interface{}
	if project != "" {
		conds = append(conds, "("+projectKeyExpr+") = ?")
		whereArgs = append(whereArgs, project)
	}
	if origin != "" {
		conds = append(conds, "s.origin = ?")
		whereArgs = append(whereArgs, origin)
	}
	if cluster != "" {
		conds = append(conds, "s.cluster = ?")
		whereArgs = append(whereArgs, cluster)
	}
	if workloadKind != "" {
		conds = append(conds, "s.workload_kind = ?")
		whereArgs = append(whereArgs, workloadKind)
	}
	if workloadName != "" {
		conds = append(conds, "s.workload_name = ?")
		whereArgs = append(whereArgs, workloadName)
	}
	if workloadUID != "" {
		conds = append(conds, "s.workload_uid = ?")
		whereArgs = append(whereArgs, workloadUID)
	}
	if search != "" {
		conds = append(conds, "(s.document_name ILIKE ? OR s.source_file ILIKE ?)")
		pattern := "%" + escapeLikePattern(search) + "%"
		whereArgs = append(whereArgs, pattern, pattern)
	}
	if minQuality > 0 {
		conds = append(conds, "s.quality_score >= ?")
		whereArgs = append(whereArgs, minQuality)
	}
	if digest != "" {
		conds = append(conds, "s.image_digest = ?")
		whereArgs = append(whereArgs, digest)
	}
	if imagePrefix != "" {
		conds = append(conds, "startsWith(s.image_ref, ?)")
		whereArgs = append(whereArgs, imagePrefix)
	}
	whereClause := ""
	if len(conds) > 0 {
		whereClause = "WHERE " + strings.Join(conds, " AND ")
	}

	// Count total (with filters).
	var total uint64
	countQuery := "SELECT count() FROM (SELECT * FROM sboms FINAL) AS s " + whereClause
	if err := c.Conn.QueryRow(ctx, countQuery, whereArgs...).Scan(&total); err != nil {
		return nil, fmt.Errorf("failed to count sboms: %w", err)
	}

	query := fmt.Sprintf(`
		SELECT
			s.sbom_id,
			s.source_file,
			s.spdx_version,
			s.document_name,
			s.document_version,
			s.ingested_at,
			s.source_repo,
			s.source_ref,
			s.image_ref,
			s.image_digest,
			s.cluster,
			s.namespace,
			s.project,
			s.origin,
			s.uploaded_by,
			s.workload_kind,
			s.workload_name,
			s.workload_uid,
			ifNull(p.pkg_count, 0) AS package_count,
			ifNull(v.vuln_count, 0) AS vuln_count,
			s.quality_score,
			s.quality_flags
		FROM (SELECT * FROM sboms FINAL) AS s
		LEFT JOIN (
			SELECT sbom_id, length(package_names) AS pkg_count
			FROM sbom_packages FINAL
		) AS p ON s.sbom_id = p.sbom_id
		LEFT JOIN (
			SELECT sbom_id, count() AS vuln_count
			FROM vulnerabilities FINAL
			GROUP BY sbom_id
		) AS v ON s.sbom_id = v.sbom_id
		%s
		ORDER BY s.document_name ASC, s.ingested_at DESC
		LIMIT ? OFFSET ?
	`, whereClause)

	args := append(whereArgs, pageSize, offset)
	rows, err := c.Conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query sboms: %w", err)
	}
	defer rows.Close()

	var items []dto.SBOMListItem
	for rows.Next() {
		var item dto.SBOMListItem
		var ingestedAt time.Time
		if err := rows.Scan(
			&item.SBOMID, &item.SourceFile, &item.SPDXVersion,
			&item.DocumentName, &item.DocumentVersion, &ingestedAt,
			&item.SourceRepo, &item.SourceRef,
			&item.ImageRef, &item.ImageDigest,
			&item.Cluster, &item.Namespace, &item.Project, &item.Origin, &item.UploadedBy,
			&item.WorkloadKind, &item.WorkloadName, &item.WorkloadUID,
			&item.PackageCount, &item.VulnCount,
			&item.QualityScore, &item.QualityFlags,
		); err != nil {
			return nil, fmt.Errorf("failed to scan sbom row: %w", err)
		}
		item.IngestedAt = ingestedAt.Format(time.RFC3339)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}

	if items == nil {
		items = []dto.SBOMListItem{}
	}

	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close sbom rows: %w", err)
	}
	if err := c.addCryptoListCounts(ctx, items); err != nil {
		return nil, err
	}

	return &dto.PaginatedResponse[dto.SBOMListItem]{
		Data:     items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// QueryQualityStats computes corpus-wide quality statistics and tool-level averages (#537).
func (c *Client) QueryQualityStats(ctx context.Context) (*dto.QualityStatsResponse, error) {
	resp := &dto.QualityStatsResponse{
		ToolSummaries: []dto.ToolQualitySummary{},
	}

	err := c.Conn.QueryRow(ctx, `
		SELECT
			round(ifNull(avgOrNull(quality_score), 0), 1), -- avg is NaN over no rows
			count(),
			countIf(quality_score < 60)
		FROM sboms FINAL
	`).Scan(&resp.AverageQualityScore, &resp.TotalSBOMs, &resp.LowQualitySBOMs)
	if err != nil {
		return nil, fmt.Errorf("failed to query overall quality stats: %w", err)
	}

	rows, err := c.Conn.Query(ctx, `
		SELECT
			arrayJoin(creator_tools) AS tool,
			count() AS sbom_count,
			round(avg(quality_score), 1) AS avg_score,
			countIf(quality_score < 60) AS low_quality_count
		FROM sboms FINAL
		WHERE length(creator_tools) > 0
		GROUP BY tool
		ORDER BY sbom_count DESC
		LIMIT 50
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query tool quality stats: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var s dto.ToolQualitySummary
		if err := rows.Scan(&s.ToolName, &s.SBOMCount, &s.AverageQualityScore, &s.LowQualityCount); err != nil {
			return nil, fmt.Errorf("failed to scan tool quality row: %w", err)
		}
		resp.ToolSummaries = append(resp.ToolSummaries, s)
	}
	return resp, rows.Err()
}

// vulnerabilityListSQL is the instance-wide finding listing shared by the
// paginated JSON endpoint and the CSV export (#266), so both return exactly
// the same rows. The ORDER BY ends in the row's identity: without the
// tie-breakers, findings with equal severity and discovered_at could swap
// places between two LIMIT/OFFSET pages and appear twice or not at all.
// VulnFilter narrows the vulnerability listing to the SBOMs of an ownership
// slice (#459). Values within one field are ORed, fields are ANDed; an empty
// field does not filter. Ownership is read from sboms, not from the finding
// row, so cluster, namespace, project and tags follow the same identity rule
// as the project and fleet views.
type VulnFilter struct {
	Clusters, Namespaces, Projects, Tags []string
	// ParentMembers is ?parent= resolved to its projects by the caller;
	// parents are computed in Go, not stored.
	ParentMembers []string
	// Reachability filters findings by evidence ("reachable", "not_reachable", "unknown").
	Reachability string
	// ExploitAvailable (?exploit=available) keeps only findings with public
	// exploit code. Honoured by the finding listings (vulnWhere), not by the
	// dashboard counts.
	ExploitAvailable bool
	// KEVOnly (?kev=true) keeps only findings listed in the KEV catalogue (#410).
	KEVOnly bool
	// Origin (#455) restricts to findings from SBOMs produced under that origin.
	Origin string
	// CWE filters findings by weakness class (#409): ?cwe=CWE-79. Exact
	// match against the stored cwe_ids.
	CWE string
	// Source filters findings by advisory_source ("private", "osv", etc.).
	Source string
	// MinCVSS (#408) keeps findings with cvss_score >= *MinCVSS.
	MinCVSS *float32
	// Sort (#408, #64) selects an explicit ordering ("cvss_score",
	// "epss_score"); empty keeps the default severity + discovery order.
	Sort string
	// Status filters findings by derived remediation_status (#411):
	// open, in_progress, mitigated, fixed, not_affected, or overdue.
	Status string
}

// VulnListOptions carries optional CVSS and KEV filtering and ordering for
// per-SBOM and per-project vulnerability listings (#408, #410).
type VulnListOptions struct {
	MinCVSS *float32
	Sort    string
	KEVOnly bool
}

// ownerPredicate restricts sbom_id to the SBOMs matching f, or returns ""
// when f filters nothing. asString is for vex_statements, which stores
// sbom_id as String.
func ownerPredicate(f VulnFilter, asString bool) (string, []any) {
	var owner []string
	var args []any
	for _, c := range []struct {
		vals []string
		pred string
	}{
		{f.Clusters, "s.cluster IN (?)"},
		{f.Namespaces, "s.namespace IN (?)"},
		{f.Projects, "s.project_name IN (?)"},
		{f.ParentMembers, "s.project_name IN (?)"},
		{f.Tags, "hasAny(s.tags, ?)"},
	} {
		if len(c.vals) > 0 {
			owner = append(owner, c.pred)
			args = append(args, c.vals)
		}
	}
	if f.Origin != "" {
		owner = append(owner, "s.origin = ?")
		args = append(args, f.Origin)
	}
	if len(owner) == 0 {
		return "", nil
	}
	id := "s.sbom_id"
	if asString {
		id = "toString(s.sbom_id)"
	}
	return "sbom_id IN (SELECT " + id + " FROM " + projectSBOMs + " AS s WHERE " + strings.Join(owner, " AND ") + ")", args
}

// ownerWhere is ownerPredicate as a WHERE clause ("" when unfiltered).
func ownerWhere(f VulnFilter, asString bool) (string, []any) {
	pred, args := ownerPredicate(f, asString)
	if pred == "" {
		return "", nil
	}
	return " WHERE " + pred, args
}

// vulnWhere combines the scope and ownership predicates into a WHERE clause
// over vulnerabilities, with its placeholder args.
func vulnWhere(scope string, f VulnFilter) (string, []any) {
	var preds []string
	var args []any
	if pred := depthPredicate(scope, "dependency_depth"); pred != "" {
		preds = append(preds, pred)
	}
	if f.Reachability != "" {
		preds = append(preds, "reachability = ?")
		args = append(args, f.Reachability)
	}
	if f.CWE != "" {
		preds = append(preds, "has(cwe_ids, ?)")
		args = append(args, f.CWE)
	}
	if f.Source != "" {
		preds = append(preds, "advisory_source = ?")
		args = append(args, f.Source)
	}
	if f.MinCVSS != nil {
		preds = append(preds, "cvss_score >= ?")
		args = append(args, *f.MinCVSS)
	}
	owner, ownerArgs := ownerPredicate(f, false)
	if owner != "" {
		preds = append(preds, owner)
		args = append(args, ownerArgs...)
	}
	if f.ExploitAvailable {
		preds = append(preds, exploitPredicate)
	}
	if f.KEVOnly {
		preds = append(preds, kevPredicate)
	}
	if len(preds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(preds, " AND "), args
}

func vulnerabilityListSQL(scopeWhere string) string {
	return vulnerabilityListSQLSorted(scopeWhere, "")
}

func vulnerabilityListSQLSorted(scopeWhere, sortBy string) string {
	return vulnerabilityListSQLWithOrder(scopeWhere, sortBy, true)
}

func vulnerabilityListSQLUnsorted(scopeWhere string) string {
	return vulnerabilityListSQLWithOrder(scopeWhere, "", false)
}

func vulnerabilityListSQLWithOrder(scopeWhere, sortBy string, ordered bool) string {
	orderBy := "v.severity ASC, if(" + kevPredicateFor("v") + ", 0, 1) ASC, v.discovered_at DESC, v.vuln_id ASC, v.purl ASC, v.sbom_id ASC"
	epssJoin := ""
	switch sortBy {
	case "cvss_score":
		orderBy = "v.cvss_score DESC, " + orderBy
	case "epss_score":
		// Joins the external table withEPSSSortTable sends. Unscored
		// findings join as 0 and sort with the lowest scores.
		epssJoin = `
		LEFT JOIN ` + epssSortTable + ` AS ep ON ep.vuln_id = v.vuln_id`
		orderBy = "ep.epss_score DESC, " + orderBy
	}
	query := `
		SELECT
			v.vuln_id AS vuln_id, v.severity, v.cvss_score, v.cvss_vector, v.cvss_version, v.purl AS purl, v.summary,
			v.fixed_version, v.source_file, v.discovered_at,
			v.dependency_depth, v.aliases AS aliases, v.cwe_ids,
			v.advisory_source, v.advisory_status, v.component_location,
			ifNull(vx.vex_status, '') AS vex_status,
			ifNull(vx.vex_justification, '') AS vex_justification,
			ifNull(vx.vex_action_statement, '') AS vex_action_statement,
			ifNull(vx.vex_impact_statement, '') AS vex_impact_statement,
			ifNull(vx.vex_action_statement_timestamp, toDateTime(0)) AS vex_action_statement_timestamp,
			ifNull(vx.winning_timestamp, toDateTime(0)) AS vex_timestamp,
			ifNull(vx.vex_statement_id, '') AS vex_statement_id,
			ifNull(vx.vex_author, '') AS vex_author,
			ifNull(vx.vex_tooling, '') AS vex_tooling,
			ifNull(q.has_no_dep_graph, 0) AS has_no_dep_graph,
			v.reachability, v.evidence_source, v.evidence_ref, v.evidence_at,
			v.sbom_id AS sbom_id
		FROM (SELECT * FROM vulnerabilities FINAL` + scopeWhere + `) AS v
		LEFT JOIN (
			SELECT sbom_id, has(quality_flags, 'no-dependency-graph') AS has_no_dep_graph
			FROM sboms FINAL
		) AS q ON q.sbom_id = v.sbom_id
		LEFT JOIN (
			SELECT
				toString(f.sbom_id) AS sbom_id, f.vuln_id AS vuln_id, f.purl AS purl,
				argMax(s.status, s.vex_timestamp) AS vex_status,
				argMax(s.justification, s.vex_timestamp) AS vex_justification,
				argMax(s.action_statement, s.vex_timestamp) AS vex_action_statement,
				argMax(s.impact_statement, s.vex_timestamp) AS vex_impact_statement,
				argMax(s.action_statement_timestamp, s.vex_timestamp) AS vex_action_statement_timestamp,
				argMax(toString(s.vex_id), s.vex_timestamp) AS vex_statement_id,
				argMax(s.author, s.vex_timestamp) AS vex_author,
				argMax(s.tooling, s.vex_timestamp) AS vex_tooling,
				max(s.vex_timestamp) AS winning_timestamp
			FROM (
				SELECT DISTINCT sbom_id, vuln_id, purl,
					arrayJoin(arrayConcat([vuln_id], aliases)) AS match_id
				FROM vulnerabilities FINAL
			) AS f
			INNER JOIN (
				SELECT sbom_id, vuln_id, product_purl, status, action_statement,
					action_statement_timestamp, impact_statement, justification,
					author, tooling, vex_id, vex_timestamp
				FROM vex_statements FINAL
				WHERE sbom_id != ''
			) AS s ON s.vuln_id = f.match_id AND s.sbom_id = toString(f.sbom_id)
			WHERE s.product_purl = f.purl OR s.product_purl = '*'
			GROUP BY f.sbom_id, f.vuln_id, f.purl
		) AS vx ON vx.vuln_id = v.vuln_id
			AND vx.purl = v.purl
			AND vx.sbom_id = toString(v.sbom_id)` + epssJoin
	if ordered {
		query += " ORDER BY " + orderBy
	}
	return query
}

// A status filter wraps the listing in another SELECT. Apply the requested
// ordering again after the KEV join, because ClickHouse does not preserve the
// subquery's order across a JOIN.
func vulnerabilityStatusListSQL(listSQL, statusExpr, sortBy, scopeWhere string, policy remediation.Policy, ordered bool) string {
	query := "SELECT filtered.* FROM (" + listSQL + ") AS filtered " +
		kevDueJoinSQL(policy, "SELECT sbom_id, vuln_id, purl, aliases FROM vulnerabilities FINAL"+scopeWhere, "filtered", "sbom_id", "vuln_id", "purl")
	if ordered && sortBy == "epss_score" {
		query += " LEFT JOIN " + epssSortTable + " AS sort_ep ON sort_ep.vuln_id = filtered.vuln_id"
	}
	query += " WHERE " + statusExpr + " = ?"
	if !ordered {
		return query
	}
	orderBy := "filtered.severity ASC, if(" + kevPredicateFor("filtered") + ", 0, 1) ASC, filtered.discovered_at DESC, filtered.vuln_id ASC, filtered.purl ASC, filtered.sbom_id ASC"
	if sortBy == "cvss_score" {
		orderBy = "filtered.cvss_score DESC, " + orderBy
	} else if sortBy == "epss_score" {
		orderBy = "sort_ep.epss_score DESC, " + orderBy
	}
	return query + " ORDER BY " + orderBy
}

// scanVulnerabilityListRow scans one row of vulnerabilityListSQL.
func scanVulnerabilityListRow(rows driver.Rows) (dto.VulnerabilityListItem, error) {
	var item dto.VulnerabilityListItem
	var discoveredAt, actionAt, vexTimestamp, evidenceAt time.Time
	var depth uint16
	var aliases []string
	var components string
	var hasNoDepGraph uint8
	var sbomID uuid.UUID
	if err := rows.Scan(
		&item.VulnID, &item.Severity, &item.CVSSScore, &item.CVSSVector, &item.CVSSVersion, &item.PURL,
		&item.Summary, &item.FixedVersion, &item.SourceFile,
		&discoveredAt, &depth, &aliases, &item.CWEIDs,
		&item.AdvisorySource, &item.AdvisoryStatus, &components,
		&item.VEXStatus,
		&item.VEXJustification,
		&item.VEXActionStatement,
		&item.VEXImpactStatement,
		&actionAt,
		&vexTimestamp,
		&item.VEXStatementID,
		&item.VEXAuthor,
		&item.VEXTooling,
		&hasNoDepGraph,
		&item.Reachability, &item.EvidenceSource, &item.EvidenceRef, &evidenceAt, &sbomID,
	); err != nil {
		return item, fmt.Errorf("failed to scan vulnerability row: %w", err)
	}
	item.AdvisoryComponents = advisoryComponents(components)
	item.Aliases, item.CVEID = identify(item.VulnID, aliases)
	item.DiscoveredAt = discoveredAt.Format(time.RFC3339)
	item.DependencyScope, item.DependencyDepth = scopeFields(depth)
	if item.DependencyScope == "unknown" && hasNoDepGraph == 1 {
		item.ScopeReason = "no-dependency-graph"
	}
	if item.VEXStatus != "" {
		item.VEXScope = "sbom"
	}
	if actionAt.Unix() > 0 {
		item.VEXActionStatementTimestamp = actionAt.Format(time.RFC3339)
	}
	if !vexTimestamp.IsZero() && vexTimestamp.Unix() > 0 {
		item.VEXTimestamp = vexTimestamp.Format(time.RFC3339)
	}
	if !evidenceAt.IsZero() && evidenceAt.Unix() > 0 {
		item.EvidenceAt = evidenceAt.Format(time.RFC3339)
	}
	return item, nil
}

// VulnerabilityCursor streams the rows of the instance-wide finding listing
// one at a time (#266). Close it when done.
//
// Rows are read ahead in batches of streamBatch so exploit references can
// be looked up once per batch instead of once per row; memory stays bounded
// by the batch, not by the export. EPSS scores are loaded once, before the
// first row (preloadEPSSScores).
type VulnerabilityCursor struct {
	c          *Client
	ctx        context.Context
	rows       driver.Rows
	kevEntries map[string][]kevEntry
	buf        []dto.VulnerabilityListItem
	pos        int
	item       dto.VulnerabilityListItem
	err        error
	epss       map[string]epssScore // preloaded scores; nil: look up per batch
}

const streamBatch = 500

// StreamVulnerabilities runs the same query as QueryVulnerabilities without
// pagination and returns a cursor over it. The query is sent before this
// returns, so a failing query is reported here — before a caller has
// written anything to its client.
func (c *Client) StreamVulnerabilities(ctx context.Context, scope string, f VulnFilter) (*VulnerabilityCursor, error) {
	kevEntries, err := c.QueryAllKEVEntries(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load KEV catalogue: %w", err)
	}
	where, whereArgs := vulnWhere(scope, f)
	args := append([]any(nil), whereArgs...)
	listSQL := vulnerabilityListSQLSorted(where, f.Sort)
	if f.Status != "" {
		policy := remediation.GetPolicy()
		statusExpr, statusArgs := remediationStatusSQL(policy, "filtered.discovered_at", "filtered.severity", "filtered.vex_status", "filtered.vex_action_statement")
		listSQL = vulnerabilityStatusListSQL(vulnerabilityListSQLUnsorted(where), statusExpr, f.Sort, where, policy, true)
		if policy.KEVOverridesSLA {
			args = append(args, whereArgs...)
		}
		args = append(args, statusArgs...)
		args = append(args, f.Status)
	}
	scores, err := c.preloadEPSSScores(ctx)
	if err != nil {
		return nil, err
	}
	queryCtx := ctx
	if f.Sort == "epss_score" {
		if queryCtx, err = c.withEPSSSortTable(ctx); err != nil {
			return nil, err
		}
	}
	rows, err := c.Conn.Query(queryCtx, listSQL, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query vulnerabilities: %w", err)
	}
	return &VulnerabilityCursor{c: c, ctx: ctx, rows: rows, kevEntries: kevEntries, epss: scores}, nil
}

// Next advances to the next finding. It returns false at the end or on an
// error; check Err afterwards.
func (cur *VulnerabilityCursor) Next() bool {
	if cur.err != nil {
		return false
	}
	if cur.pos >= len(cur.buf) && !cur.fill() {
		return false
	}
	cur.item = cur.buf[cur.pos]
	cur.pos++
	return true
}

// fill reads the next batch and attaches its exploit references and EPSS
// scores.
func (cur *VulnerabilityCursor) fill() bool {
	cur.buf, cur.pos = cur.buf[:0], 0
	for len(cur.buf) < streamBatch && cur.rows.Next() {
		item, err := scanVulnerabilityListRow(cur.rows)
		if err != nil {
			cur.err = err
			return false
		}
		cur.buf = append(cur.buf, item)
	}
	if len(cur.buf) == 0 {
		return false
	}
	if cur.c != nil {
		if err := cur.c.enrichFindings(cur.ctx, cur.buf, cur.epss); err != nil {
			cur.err = err
			return false
		}
		attachKEV(cur.buf, cur.kevEntries)
		remediation.ApplyToList(remediation.GetPolicy(), cur.buf, time.Now().UTC())
	}
	return true
}

// Item returns the current finding.
func (cur *VulnerabilityCursor) Item() dto.VulnerabilityListItem { return cur.item }

// Err returns the first scan or read error.
func (cur *VulnerabilityCursor) Err() error {
	if cur.err != nil {
		return cur.err
	}
	return cur.rows.Err()
}

// Close releases the connection.
func (cur *VulnerabilityCursor) Close() error { return cur.rows.Close() }

// QueryVulnerabilities fetches a paginated list of vulnerabilities.
//
// Every finding is returned; the VEX status is joined in for display only. There
// is deliberately no server-side "effective only" filter: hiding rows made the
// list disagree with the dashboard KPI and with the per-SBOM view, and a VEX
// status is context a reader needs to see, not a reason to drop the row.
//
// The VEX join is pre-aggregated with argMax(status, vex_timestamp) so the
// latest-wins rule (#335) applies and a finding covered by several statements
// still yields exactly one row. Scope is per SBOM (#350), and a statement
// naming a product with no subcomponents ('*') covers every component of it.
//
// scope ("" or a depgraph scope label) restricts the listing to findings
// whose package is pulled in that way (direct, transitive, …); f restricts
// it to an ownership/origin slice (#459, #455).
func (c *Client) QueryVulnerabilities(ctx context.Context, page, pageSize uint64, scope string, f VulnFilter) (*dto.PaginatedResponse[dto.VulnerabilityListItem], error) {
	if page == 0 {
		page = 1
	}
	offset := (page - 1) * pageSize

	scopeWhere, args := vulnWhere(scope, f)
	listSQL := vulnerabilityListSQLSorted(scopeWhere, f.Sort)
	listArgs := args

	var total uint64
	if f.Status == "" {
		if err := c.Conn.QueryRow(ctx, `
			SELECT count() FROM (SELECT * FROM vulnerabilities FINAL)`+scopeWhere+`
		`, args...).Scan(&total); err != nil {
			return nil, fmt.Errorf("failed to count vulnerabilities: %w", err)
		}
	} else {
		policy := remediation.GetPolicy()
		statusExpr, statusArgs := remediationStatusSQL(policy, "filtered.discovered_at", "filtered.severity", "filtered.vex_status", "filtered.vex_action_statement")
		baseSQL := vulnerabilityListSQLUnsorted(scopeWhere)
		listSQL = vulnerabilityStatusListSQL(baseSQL, statusExpr, f.Sort, scopeWhere, policy, true)
		countSQL := vulnerabilityStatusListSQL(baseSQL, statusExpr, f.Sort, scopeWhere, policy, false)
		listArgs = make([]any, 0, 2*len(args)+len(statusArgs)+1)
		listArgs = append(listArgs, args...)
		if policy.KEVOverridesSLA {
			listArgs = append(listArgs, args...)
		}
		listArgs = append(listArgs, statusArgs...)
		listArgs = append(listArgs, f.Status)
		if err := c.Conn.QueryRow(ctx, "SELECT count() FROM ("+countSQL+")", listArgs...).Scan(&total); err != nil {
			return nil, fmt.Errorf("failed to count vulnerabilities by status: %w", err)
		}
	}

	listCtx := ctx
	if f.Sort == "epss_score" {
		var err error
		if listCtx, err = c.withEPSSSortTable(ctx); err != nil {
			return nil, err
		}
	}
	rows, err := c.Conn.Query(listCtx, listSQL+`
		LIMIT ? OFFSET ?
	`, append(append([]any(nil), listArgs...), pageSize, offset)...)
	if err != nil {
		return nil, fmt.Errorf("failed to query vulnerabilities: %w", err)
	}
	defer rows.Close()

	var items []dto.VulnerabilityListItem
	for rows.Next() {
		item, err := scanVulnerabilityListRow(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read vulnerability rows: %w", err)
	}
	if err := c.enrichFindings(ctx, items, nil); err != nil {
		return nil, err
	}
	if err := c.enrichKEV(ctx, items); err != nil {
		return nil, err
	}
	remediation.ApplyToList(remediation.GetPolicy(), items, time.Now().UTC())

	if items == nil {
		items = []dto.VulnerabilityListItem{}
	}

	return &dto.PaginatedResponse[dto.VulnerabilityListItem]{
		Data:     items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// QueryOrigins returns all distinct non-empty origins with their SBOM counts (#455).
func (c *Client) QueryOrigins(ctx context.Context) ([]dto.OriginItem, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT origin, count() AS sbom_count
		FROM sboms FINAL
		WHERE origin != ''
		GROUP BY origin
		ORDER BY sbom_count DESC, origin ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query origins: %w", err)
	}
	defer rows.Close()

	var items []dto.OriginItem
	for rows.Next() {
		var item dto.OriginItem
		if err := rows.Scan(&item.Origin, &item.SBOMCount); err != nil {
			return nil, fmt.Errorf("failed to scan origin item: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}
	if items == nil {
		items = []dto.OriginItem{}
	}
	return items, nil
}

// QueryLicenseCompliance fetches license compliance records aggregated by
// license. The per-SBOM list (affected_sboms) is only built when licenseID
// names one license: across all licenses it was 264k entries and 27 MB on a
// 19k-SBOM instance, which the ingress cut off at 10 MiB (#447).
func (c *Client) QueryLicenseCompliance(ctx context.Context, licenseID string) ([]dto.LicenseComplianceItem, error) {
	var rows driver.Rows
	var err error
	if licenseID == "" {
		rows, err = c.Conn.Query(ctx, `
		SELECT
			lc.license_id,
			lc.category,
			sum(lc.package_count) AS total_packages,
			arrayDistinct(groupArrayArray(lc.non_compliant_packages)) AS all_non_compliant,
			arrayDistinct(groupArrayArray(lc.exempted_packages)) AS all_exempted,
			any(lc.exemption_reason) AS exemption_reason,
			count(DISTINCT lc.sbom_id) AS sbom_count,
			[] AS sbom_ids,
			[] AS sbom_names
		FROM (SELECT * FROM license_compliance FINAL) AS lc
		GROUP BY lc.license_id, lc.category
		ORDER BY total_packages DESC
	`)
	} else {
		rows, err = c.Conn.Query(ctx, `
		SELECT
			lc.license_id,
			lc.category,
			sum(lc.package_count) AS total_packages,
			arrayDistinct(groupArrayArray(lc.non_compliant_packages)) AS all_non_compliant,
			arrayDistinct(groupArrayArray(lc.exempted_packages)) AS all_exempted,
			any(lc.exemption_reason) AS exemption_reason,
			count(DISTINCT lc.sbom_id) AS sbom_count,
			arrayMap(p -> p.1, arraySort(p -> (p.2, p.1), groupUniqArray((toString(lc.sbom_id), ifNull(s.document_name, lc.source_file))))) AS sbom_ids,
			arrayMap(p -> p.2, arraySort(p -> (p.2, p.1), groupUniqArray((toString(lc.sbom_id), ifNull(s.document_name, lc.source_file))))) AS sbom_names
		FROM (SELECT * FROM license_compliance FINAL WHERE license_id = ?) AS lc
		LEFT JOIN (SELECT sbom_id, document_name FROM sboms FINAL) AS s ON s.sbom_id = lc.sbom_id
		GROUP BY lc.license_id, lc.category
		ORDER BY total_packages DESC
	`, licenseID)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query license compliance: %w", err)
	}
	defer rows.Close()

	var items []dto.LicenseComplianceItem
	for rows.Next() {
		var item dto.LicenseComplianceItem
		var nonCompliant []string
		var exempted []string
		var exemptionReason string
		var sbomCount uint64
		var sbomIDs []string
		var sbomNames []string
		if err := rows.Scan(&item.LicenseID, &item.Category, &item.PackageCount, &nonCompliant, &exempted, &exemptionReason, &sbomCount, &sbomIDs, &sbomNames); err != nil {
			return nil, fmt.Errorf("failed to scan license row: %w", err)
		}
		item.SBOMCount = int(sbomCount)
		if len(nonCompliant) > 0 {
			item.NonCompliantPackages = nonCompliant
		}
		if len(exempted) > 0 {
			item.ExemptedPackages = exempted
			item.ExemptionReason = exemptionReason
		}
		for i, id := range sbomIDs {
			name := ""
			if i < len(sbomNames) {
				name = sbomNames[i]
			}
			item.AffectedSBOMs = append(item.AffectedSBOMs, dto.LicenseAffectedSBOM{
				SBOMID:       id,
				DocumentName: name,
			})
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}

	if items == nil {
		items = []dto.LicenseComplianceItem{}
	}

	return items, nil
}

// QuerySBOMDependencies fetches the dependency tree for a specific SBOM.
func (c *Client) QuerySBOMDependencies(ctx context.Context, sbomID string) ([]dto.DependencyNode, error) {
	var (
		spdxIDs    []string
		names      []string
		versions   []string
		purls      []string
		licenses   []string
		sources    []string
		relSources []uint32
		relTargets []uint32
		relTypes   []string
		depths     []uint16
	)

	err := c.Conn.QueryRow(ctx, `
		SELECT
			package_spdx_ids, package_names, package_versions,
			package_purls, package_licenses, package_license_sources,
			rel_source_indices, rel_target_indices, rel_types,
			package_depths
		FROM sbom_packages
		WHERE sbom_id = ?
		LIMIT 1
	`, sbomID).Scan(
		&spdxIDs, &names, &versions, &purls, &licenses, &sources,
		&relSources, &relTargets, &relTypes, &depths,
	)
	if isNoRows(err) {
		// No package row is not necessarily an error: the sboms row is
		// written before the packages, so a document that is mid-ingest (or
		// re-ingest) has none yet. Only an id that is not in sboms at all is
		// a 404; reporting both as a 500 filled the log with ERROR lines.
		exists, existsErr := c.sbomExists(ctx, sbomID)
		if existsErr != nil {
			return nil, existsErr
		}
		if !exists {
			return nil, ErrSBOMNotFound
		}
		return []dto.DependencyNode{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query sbom_packages for %s: %w", sbomID, err)
	}

	// Build a children map from relationship arrays.
	childrenMap := make(map[uint32][]uint32)
	for i := range relSources {
		if i < len(relTargets) {
			childrenMap[relSources[i]] = append(childrenMap[relSources[i]], relTargets[i])
		}
	}

	nodes := make([]dto.DependencyNode, len(names))
	for i := range names {
		idx := uint32(i)
		lic := ""
		if i < len(licenses) {
			lic = licenses[i]
		}
		purl := ""
		if i < len(purls) {
			purl = purls[i]
		}
		spdxID := ""
		if i < len(spdxIDs) {
			spdxID = spdxIDs[i]
		}
		version := ""
		if i < len(versions) {
			version = versions[i]
		}
		source := ""
		if i < len(sources) {
			source = sources[i]
		}

		children := childrenMap[idx]
		if children == nil {
			children = []uint32{}
		}

		scope, depth := scopeFields(depgraph.DepthOf(depths, i))
		nodes[i] = dto.DependencyNode{
			Index:           idx,
			SPDXID:          spdxID,
			Name:            names[i],
			Version:         version,
			PURL:            purl,
			License:         lic,
			LicenseSource:   source,
			Children:        children,
			DependencyScope: scope,
			DependencyDepth: depth,
		}
	}

	return nodes, nil
}

// QueryVEXStatements fetches a paginated list of VEX statements.
func (c *Client) QueryVEXStatements(ctx context.Context, page, pageSize uint64) (*dto.PaginatedResponse[dto.VEXStatementItem], error) {
	if page == 0 {
		page = 1
	}
	offset := (page - 1) * pageSize

	var total uint64
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM vex_statements FINAL").Scan(&total); err != nil {
		return nil, fmt.Errorf("failed to count vex_statements: %w", err)
	}

	rows, err := c.Conn.Query(ctx, `
		SELECT vex_id, document_id, source_file, sbom_id, product_purl,
			   vuln_id, status, justification, impact_statement,
			   action_statement, vex_timestamp, ingested_at,
			   author, role, tooling, status_notes
		FROM vex_statements FINAL
		ORDER BY vex_timestamp DESC
		LIMIT ? OFFSET ?
	`, pageSize, offset)
	if err != nil {
		return nil, fmt.Errorf("failed to query vex_statements: %w", err)
	}
	defer rows.Close()

	var items []dto.VEXStatementItem
	for rows.Next() {
		var item dto.VEXStatementItem
		var vexTimestamp, ingestedAt time.Time
		if err := rows.Scan(
			&item.VEXID, &item.DocumentID, &item.SourceFile, &item.SBOMID, &item.ProductPURL,
			&item.VulnID, &item.Status, &item.Justification, &item.ImpactStatement,
			&item.ActionStatement, &vexTimestamp, &ingestedAt,
			&item.Author, &item.Role, &item.Tooling, &item.StatusNotes,
		); err != nil {
			return nil, fmt.Errorf("failed to scan vex row: %w", err)
		}
		item.VEXTimestamp = vexTimestamp.Format(time.RFC3339)
		item.IngestedAt = ingestedAt.Format(time.RFC3339)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}

	if items == nil {
		items = []dto.VEXStatementItem{}
	}
	if err := c.attachVEXAliases(ctx, items); err != nil {
		return nil, err
	}

	// One pass over sbom_packages for every PURL on the page: the previous
	// per-PURL full scan timed out at the ingress on large instances.
	purls := make([]string, 0, len(items))
	for _, item := range items {
		if item.ProductPURL != "" {
			purls = append(purls, item.ProductPURL)
		}
	}
	purlToSBOMs := make(map[string][]dto.VEXAffectedSBOM)
	if len(purls) > 0 {
		sbomRows, err := c.Conn.Query(ctx, `
			SELECT DISTINCT hit, toString(p.sbom_id), ifNull(s.document_name, p.source_file)
			FROM sbom_packages AS p
			ARRAY JOIN arrayFilter(x -> x IN (?), p.package_purls) AS hit
			LEFT JOIN (SELECT sbom_id, document_name FROM sboms) AS s ON s.sbom_id = p.sbom_id
		`, purls)
		if err != nil {
			return nil, fmt.Errorf("failed to query affected sboms: %w", err)
		}
		defer sbomRows.Close()
		for sbomRows.Next() {
			var purl, sbomID, docName string
			if err := sbomRows.Scan(&purl, &sbomID, &docName); err != nil {
				return nil, fmt.Errorf("failed to scan affected sbom: %w", err)
			}
			purlToSBOMs[purl] = append(purlToSBOMs[purl], dto.VEXAffectedSBOM{SBOMID: sbomID, DocumentName: docName})
		}
		if err := sbomRows.Err(); err != nil {
			return nil, fmt.Errorf("rows error: %w", err)
		}
	}

	// Attach affected SBOMs to each VEX item.
	for i := range items {
		if sboms, ok := purlToSBOMs[items[i].ProductPURL]; ok {
			items[i].AffectedSBOMs = sboms
		}
	}

	return &dto.PaginatedResponse[dto.VEXStatementItem]{
		Data:     items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// QuerySBOMSourceFile returns the source_file path for a given SBOM ID.
// Returns empty string if the SBOM is not found.
func (c *Client) QuerySBOMSourceFile(ctx context.Context, sbomID string) (string, error) {
	var sourceFile string
	err := c.Conn.QueryRow(ctx,
		"SELECT source_file FROM sboms FINAL WHERE sbom_id = ? LIMIT 1", sbomID).Scan(&sourceFile)
	if err != nil {
		return "", fmt.Errorf("failed to query source file for sbom %s: %w", sbomID, err)
	}
	return sourceFile, nil
}

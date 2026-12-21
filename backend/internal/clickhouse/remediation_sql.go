package clickhouse

import (
	"context"
	"fmt"

	"github.com/seebom-labs/bomhort/backend/internal/remediation"
)

// remediationStatusSQL builds a ClickHouse expression that computes the
// query-time sla_status for a finding row matching remediation.EvaluateWithAdvisory.
// Every policy threshold is passed as a bound parameter.
func remediationStatusSQL(p remediation.Policy, discCol, sevCol, vexCol, actionCol, advCol string) (string, []any) {
	dueExpr := fmt.Sprintf(
		"addDays(toDateTime(%s), multiIf(upper(%s) = 'CRITICAL', ?, upper(%s) = 'HIGH', ?, upper(%s) = 'MEDIUM', ?, ?) + if(lower(%s) = 'under_investigation' OR (trimBoth(lower(%s)) = '' AND lower(%s) = 'under_investigation'), ?, 0))",
		discCol, sevCol, sevCol, sevCol, vexCol, vexCol, advCol,
	)
	baseExpr := fmt.Sprintf(
		"multiIf(lower(%s) = 'not_affected', 'not_affected', lower(%s) = 'fixed', 'fixed', lower(%s) = 'under_investigation', 'in_progress', lower(%s) = 'affected' AND trimBoth(%s) != '', 'in_progress', lower(%s) = 'affected', 'open', lower(%s) = 'not_affected', 'not_affected', lower(%s) = 'fixed', 'fixed', lower(%s) = 'under_investigation', 'under_investigation', lower(%s) = 'pending_upstream_fix', 'pending_upstream_fix', lower(%s) = 'fix_not_planned', 'fix_not_planned', 'open')",
		vexCol, vexCol, vexCol, vexCol, actionCol, vexCol, advCol, advCol, advCol, advCol, advCol,
	)
	pausesExpr := fmt.Sprintf(
		"if(trimBoth(lower(%s)) != '', has(?, lower(%s)), (lower(%s) IN ('not_affected', 'fixed') AND has(?, lower(%s))) OR has(?, lower(%s)))",
		vexCol, vexCol, advCol, advCol, advCol,
	)
	expr := fmt.Sprintf(
		"if(%s OR toUnixTimestamp(%s) = 0, %s, if((%s IN ('open', 'in_progress', 'under_investigation', 'pending_upstream_fix')) AND %s < now('UTC'), 'overdue', %s))",
		pausesExpr, discCol, baseExpr, baseExpr, dueExpr, baseExpr,
	)
	paused := p.PausedByVEXStatus
	if paused == nil {
		paused = []string{}
	}
	pausedAdv := p.PausedByAdvisoryStatus
	if pausedAdv == nil {
		pausedAdv = []string{}
	}
	args := []any{
		paused,
		paused,
		pausedAdv,
		p.SLADays.Critical,
		p.SLADays.High,
		p.SLADays.Medium,
		p.SLADays.Low,
		p.UnderInvestigationGraceDays,
	}
	return expr, args
}

// remediationDueSQL builds a ClickHouse expression for the finding's SLA due
// timestamp using the active remediation policy.
func remediationDueSQL(p remediation.Policy, discCol, sevCol, vexCol, advCol string) (string, []any) {
	expr := fmt.Sprintf(
		"addDays(toDateTime(%s), multiIf(upper(%s) = 'CRITICAL', ?, upper(%s) = 'HIGH', ?, upper(%s) = 'MEDIUM', ?, ?) + if(lower(%s) = 'under_investigation' OR (trimBoth(lower(%s)) = '' AND lower(%s) = 'under_investigation'), ?, 0))",
		discCol, sevCol, sevCol, sevCol, vexCol, vexCol, advCol,
	)
	args := []any{
		p.SLADays.Critical,
		p.SLADays.High,
		p.SLADays.Medium,
		p.SLADays.Low,
		p.UnderInvestigationGraceDays,
	}
	return expr, args
}

// queryRemediationCounts computes overdue_count and due_within_7d_count over
// vulnerabilities filtered by ownerWhere (for QueryDashboardStats).
// Reuses remediationStatusSQL so KPI counts always agree with ?status=overdue
// under any policy, including policies where fixed/not_affected do not pause
// the clock.
func (c *Client) queryRemediationCounts(ctx context.Context, ownerWhereSQL string, ownerArgs []any) (overdue, due7d uint64, err error) {
	p := remediation.GetPolicy()
	statusExpr, statusArgs := remediationStatusSQL(p, "v.discovered_at", "v.severity", "ifNull(vx.vex_status, '')", "ifNull(vx.vex_action_statement, '')", "v.advisory_status")
	dueExpr, dueArgs := remediationDueSQL(p, "v.discovered_at", "v.severity", "ifNull(vx.vex_status, '')", "v.advisory_status")
	paused := p.PausedByVEXStatus
	if paused == nil {
		paused = []string{}
	}
	pausedAdv := p.PausedByAdvisoryStatus
	if pausedAdv == nil {
		pausedAdv = []string{}
	}

	query := `
		SELECT
			countIf(` + statusExpr + ` = 'overdue') AS overdue_cnt,
			countIf(` + statusExpr + ` IN ('open', 'in_progress', 'under_investigation', 'pending_upstream_fix') AND NOT if(trimBoth(lower(ifNull(vx.vex_status, ''))) != '', has(?, lower(ifNull(vx.vex_status, ''))), (lower(v.advisory_status) IN ('not_affected', 'fixed') AND has(?, lower(v.advisory_status))) OR has(?, lower(v.advisory_status))) AND toUnixTimestamp(v.discovered_at) > 0 AND ` + dueExpr + ` >= now('UTC') AND ` + dueExpr + ` < addDays(now('UTC'), 8)) AS due7_cnt
		FROM (
			SELECT sbom_id, vuln_id, purl, severity, advisory_status, discovered_at
			FROM vulnerabilities FINAL` + ownerWhereSQL + `
		) AS v
		LEFT JOIN (
			SELECT
				toString(f.sbom_id) AS sbom_id, f.vuln_id AS vuln_id, f.purl AS purl,
				argMax(s.status, s.vex_timestamp) AS vex_status,
				argMax(s.action_statement, s.vex_timestamp) AS vex_action_statement
			FROM (
				SELECT DISTINCT sbom_id, vuln_id, purl,
					arrayJoin(arrayConcat([vuln_id], aliases)) AS match_id
				FROM vulnerabilities FINAL` + ownerWhereSQL + `
			) AS f
			INNER JOIN (
				SELECT sbom_id, vuln_id, product_purl, status, action_statement, vex_timestamp
				FROM vex_statements FINAL
				WHERE sbom_id != ''
			) AS s ON s.vuln_id = f.match_id AND s.sbom_id = toString(f.sbom_id)
			WHERE s.product_purl = f.purl OR s.product_purl = '*'
			GROUP BY f.sbom_id, f.vuln_id, f.purl
		) AS vx ON vx.vuln_id = v.vuln_id
			AND vx.purl = v.purl
			AND vx.sbom_id = toString(v.sbom_id)
	`

	args := make([]any, 0, 2*len(statusArgs)+3+2*len(dueArgs)+2*len(ownerArgs))
	args = append(args, statusArgs...)
	args = append(args, statusArgs...)
	args = append(args, paused, paused, pausedAdv)
	args = append(args, dueArgs...)
	args = append(args, dueArgs...)
	args = append(args, ownerArgs...)
	args = append(args, ownerArgs...)

	if err := c.Conn.QueryRow(ctx, query, args...).Scan(&overdue, &due7d); err != nil {
		return 0, 0, fmt.Errorf("failed to count remediation SLA stats: %w", err)
	}
	return overdue, due7d, nil
}

// queryProjectRemediationCounts computes overdue_count and due_within_7d_count
// over distinct (vuln_id, purl) pairs of one project (matching QueryProjectDetail).
func (c *Client) queryProjectRemediationCounts(ctx context.Context, name string) (overdue, due7d uint64, err error) {
	p := remediation.GetPolicy()
	statusExpr, statusArgs := remediationStatusSQL(p, "f.discovered_at", "f.severity", "ifNull(vx.vex_status, '')", "ifNull(vx.vex_action_statement, '')", "f.advisory_status")
	dueExpr, dueArgs := remediationDueSQL(p, "f.discovered_at", "f.severity", "ifNull(vx.vex_status, '')", "f.advisory_status")
	paused := p.PausedByVEXStatus
	if paused == nil {
		paused = []string{}
	}
	pausedAdv := p.PausedByAdvisoryStatus
	if pausedAdv == nil {
		pausedAdv = []string{}
	}

	query := fmt.Sprintf(`
		WITH scope AS (
			SELECT sbom_id FROM %s WHERE project_name = ?
		)
		SELECT
			countIf(%s = 'overdue') AS overdue_cnt,
			countIf(%s IN ('open', 'in_progress', 'under_investigation', 'pending_upstream_fix') AND NOT if(trimBoth(lower(ifNull(vx.vex_status, ''))) != '', has(?, lower(ifNull(vx.vex_status, ''))), (lower(f.advisory_status) IN ('not_affected', 'fixed') AND has(?, lower(f.advisory_status))) OR has(?, lower(f.advisory_status))) AND toUnixTimestamp(f.discovered_at) > 0 AND %s >= now('UTC') AND %s < addDays(now('UTC'), 8)) AS due7_cnt
		FROM (
			SELECT
				v.vuln_id AS vuln_id,
				v.purl AS purl,
				argMax(v.severity, multiIf(v.severity = 'CRITICAL', 4, v.severity = 'HIGH', 3, v.severity = 'MEDIUM', 2, v.severity = 'LOW', 1, 0)) AS severity,
				argMax(v.advisory_status, v.discovered_at) AS advisory_status,
				min(v.discovered_at) AS discovered_at
			FROM (SELECT sbom_id, vuln_id, purl, severity, advisory_status, discovered_at FROM vulnerabilities FINAL) AS v
			INNER JOIN scope AS sc ON sc.sbom_id = v.sbom_id
			GROUP BY v.vuln_id, v.purl
		) AS f
		LEFT JOIN (
			SELECT
				m.vuln_id AS vuln_id, m.purl AS purl,
				argMax(st.status, st.vex_timestamp) AS vex_status,
				argMax(st.action_statement, st.vex_timestamp) AS vex_action_statement
			FROM (
				SELECT DISTINCT vuln_id, purl,
					arrayJoin(arrayConcat([vuln_id], aliases)) AS match_id
				FROM vulnerabilities FINAL WHERE sbom_id IN (SELECT sbom_id FROM scope)
			) AS m
			INNER JOIN (
				SELECT sbom_id, vuln_id, product_purl, status, action_statement, vex_timestamp
				FROM vex_statements FINAL WHERE sbom_id IN (SELECT toString(sbom_id) FROM scope)
			) AS st ON st.vuln_id = m.match_id
			WHERE st.product_purl = m.purl OR st.product_purl = '*'
			GROUP BY m.vuln_id, m.purl
		) AS vx ON vx.vuln_id = f.vuln_id AND vx.purl = f.purl
	`, projectSBOMs, statusExpr, statusExpr, dueExpr, dueExpr)

	args := make([]any, 0, 4+2*len(statusArgs)+2*len(dueArgs))
	args = append(args, name)
	args = append(args, statusArgs...)
	args = append(args, statusArgs...)
	args = append(args, paused, paused, pausedAdv)
	args = append(args, dueArgs...)
	args = append(args, dueArgs...)

	if err := c.Conn.QueryRow(ctx, query, args...).Scan(&overdue, &due7d); err != nil {
		return 0, 0, fmt.Errorf("failed to count project remediation SLA stats for %q: %w", name, err)
	}
	return overdue, due7d, nil
}

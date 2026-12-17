package clickhouse

import (
	"context"
	"fmt"
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/remediation"
)

// kevDueJoinSQL attaches one deadline per finding. Normalizing both sides
// matches the CVE lookup performed by attachKEV for the returned list rows.
func kevDueJoinSQL(p remediation.Policy, scopeSQL, findingAlias string, keys ...string) string {
	if !p.KEVOverridesSLA {
		return ""
	}
	var groupKeys, joinKeys []string
	for _, key := range keys {
		groupKeys = append(groupKeys, "m."+key)
		joinKeys = append(joinKeys, "kd."+key+" = "+findingAlias+"."+key)
	}
	return fmt.Sprintf(`LEFT JOIN (
		SELECT %s, minIf(k.due_date, k.due_date > toDate('1970-01-01')) AS kev_due
		FROM (
			SELECT DISTINCT %s,
				arrayJoin(arrayDistinct(arrayMap(id -> upper(trimBoth(id)), arrayConcat([vuln_id], aliases)))) AS match_id
			FROM (%s)
		) AS m
		INNER JOIN %s AS k ON upper(trimBoth(k.cve_id)) = m.match_id
		GROUP BY %s
	) AS kd ON %s`, strings.Join(groupKeys, ", "), strings.Join(keys, ", "), scopeSQL,
		currentKEVCatalog, strings.Join(groupKeys, ", "), strings.Join(joinKeys, " AND "))
}

// remediationStatusSQL builds a ClickHouse expression that computes the
// query-time sla_status for a finding row matching remediation.Evaluate.
// Every policy threshold is passed as a bound parameter.
func remediationStatusSQL(p remediation.Policy, discCol, sevCol, vexCol, actionCol string) (string, []any) {
	dueExpr, dueArgs := remediationDueSQL(p, discCol, sevCol, vexCol)
	baseExpr := fmt.Sprintf(
		"multiIf(lower(%s) = 'not_affected', 'not_affected', lower(%s) = 'fixed', 'fixed', lower(%s) = 'under_investigation', 'in_progress', lower(%s) = 'affected' AND trimBoth(%s) != '', 'in_progress', 'open')",
		vexCol, vexCol, vexCol, vexCol, actionCol,
	)
	expr := fmt.Sprintf(
		"if(has(?, lower(%s)) OR toUnixTimestamp(%s) = 0, %s, if((%s IN ('open', 'in_progress')) AND %s < now('UTC'), 'overdue', %s))",
		vexCol, discCol, baseExpr, baseExpr, dueExpr, baseExpr,
	)
	paused := p.PausedByVEXStatus
	if paused == nil {
		paused = []string{}
	}
	args := append([]any{paused}, dueArgs...)
	return expr, args
}

// remediationDueSQL builds the effective due timestamp from the SLA and, when
// enabled, the earliest KEV due date. KEV dates are due through 23:59:59 UTC.
func remediationDueSQL(p remediation.Policy, discCol, sevCol, vexCol string) (string, []any) {
	expr := fmt.Sprintf(
		"addDays(toDateTime(%s), multiIf(upper(%s) = 'CRITICAL', ?, upper(%s) = 'HIGH', ?, upper(%s) = 'MEDIUM', ?, ?) + if(lower(%s) = 'under_investigation', ?, 0))",
		discCol, sevCol, sevCol, sevCol, vexCol,
	)
	if p.KEVOverridesSLA {
		expr = fmt.Sprintf("if(kd.kev_due > toDate('1970-01-01'), least(%s, addSeconds(toDateTime(kd.kev_due, 'UTC'), 86399)), %s)", expr, expr)
	}
	args := []any{
		p.SLADays.Critical,
		p.SLADays.High,
		p.SLADays.Medium,
		p.SLADays.Low,
		p.UnderInvestigationGraceDays,
	}
	if p.KEVOverridesSLA {
		// The SLA expression appears twice in the if() SQL above.
		args = append(args, args...)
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
	statusExpr, statusArgs := remediationStatusSQL(p, "v.discovered_at", "v.severity", "ifNull(vx.vex_status, '')", "ifNull(vx.vex_action_statement, '')")
	dueExpr, dueArgs := remediationDueSQL(p, "v.discovered_at", "v.severity", "ifNull(vx.vex_status, '')")
	paused := p.PausedByVEXStatus
	if paused == nil {
		paused = []string{}
	}

	query := `
		SELECT
			countIf(` + statusExpr + ` = 'overdue') AS overdue_cnt,
			countIf(` + statusExpr + ` IN ('open', 'in_progress') AND NOT has(?, lower(ifNull(vx.vex_status, ''))) AND toUnixTimestamp(v.discovered_at) > 0 AND ` + dueExpr + ` >= now('UTC') AND ` + dueExpr + ` < addDays(now('UTC'), 8)) AS due7_cnt
		FROM (
			SELECT sbom_id, vuln_id, purl, severity, discovered_at, aliases
			FROM vulnerabilities FINAL` + ownerWhereSQL + `
		) AS v
		` + kevDueJoinSQL(p, "SELECT sbom_id, vuln_id, purl, aliases FROM vulnerabilities FINAL"+ownerWhereSQL, "v", "sbom_id", "vuln_id", "purl") + `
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

	args := make([]any, 0, 2*len(statusArgs)+1+2*len(dueArgs)+3*len(ownerArgs))
	args = append(args, statusArgs...)
	args = append(args, statusArgs...)
	args = append(args, paused)
	args = append(args, dueArgs...)
	args = append(args, dueArgs...)
	args = append(args, ownerArgs...)
	if p.KEVOverridesSLA {
		args = append(args, ownerArgs...)
	}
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
	statusExpr, statusArgs := remediationStatusSQL(p, "f.discovered_at", "f.severity", "ifNull(vx.vex_status, '')", "ifNull(vx.vex_action_statement, '')")
	dueExpr, dueArgs := remediationDueSQL(p, "f.discovered_at", "f.severity", "ifNull(vx.vex_status, '')")
	paused := p.PausedByVEXStatus
	if paused == nil {
		paused = []string{}
	}

	query := fmt.Sprintf(`
		WITH scope AS (
			SELECT sbom_id FROM %s WHERE project_name = ?
		)
		SELECT
			countIf(%s = 'overdue') AS overdue_cnt,
			countIf(%s IN ('open', 'in_progress') AND NOT has(?, lower(ifNull(vx.vex_status, ''))) AND toUnixTimestamp(f.discovered_at) > 0 AND %s >= now('UTC') AND %s < addDays(now('UTC'), 8)) AS due7_cnt
		FROM (
			SELECT
				v.vuln_id AS vuln_id,
				v.purl AS purl,
				argMax(v.severity, multiIf(v.severity = 'CRITICAL', 4, v.severity = 'HIGH', 3, v.severity = 'MEDIUM', 2, v.severity = 'LOW', 1, 0)) AS severity,
				min(v.discovered_at) AS discovered_at,
				arrayDistinct(arrayFlatten(groupArray(v.aliases))) AS aliases
			FROM (SELECT sbom_id, vuln_id, purl, severity, discovered_at, aliases FROM vulnerabilities FINAL) AS v
			INNER JOIN scope AS sc ON sc.sbom_id = v.sbom_id
			GROUP BY v.vuln_id, v.purl
		) AS f
		%s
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
	`, projectSBOMs, statusExpr, statusExpr, dueExpr, dueExpr,
		kevDueJoinSQL(p, "SELECT vuln_id, purl, aliases FROM vulnerabilities FINAL WHERE sbom_id IN (SELECT sbom_id FROM scope)", "f", "vuln_id", "purl"))

	args := make([]any, 0, 2+2*len(statusArgs)+2*len(dueArgs))
	args = append(args, name)
	args = append(args, statusArgs...)
	args = append(args, statusArgs...)
	args = append(args, paused)
	args = append(args, dueArgs...)
	args = append(args, dueArgs...)

	if err := c.Conn.QueryRow(ctx, query, args...).Scan(&overdue, &due7d); err != nil {
		return 0, 0, fmt.Errorf("failed to count project remediation SLA stats for %q: %w", name, err)
	}
	return overdue, due7d, nil
}

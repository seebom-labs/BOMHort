package clickhouse

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// Semantic tests for the trend queries (#518) against seeded rows: three
// versions of one project, plus a second project in another cluster that the
// ownership filter must keep out. Fixture names carry a random suffix and are
// deleted in Cleanup, like the other integration tests. Skipped without
// CLICKHOUSE_HOST.
//
// Timeline, with base = today 00:00 UTC:
//
//	base-10d+1h  v1 1.0.0 ingested: CVE-A on a@1.0 HIGH, CVE-B on b@1.0 MEDIUM, CVE-C on c@1.0 LOW; 2 violations
//	base-6d+1h   v2 1.1.0 ingested: CVE-A on a@1.1 HIGH, CVE-C on c@1.0 LOW, CVE-D on d@2.0 CRITICAL; 1 violation
//	base-5d+1h   other project ingested in another cluster: CVE-X CRITICAL; 5 violations
//	base-2d+1h   v3 1.2.0 ingested: CVE-A on a@1.2 HIGH, CVE-D on d@2.0 CRITICAL; 0 violations
//	base-2d+2h   VEX "affected" for v3 CVE-A ingested (vex_timestamp base-3d)
//	base-1d+1h   CVE-E on e@1.0 HIGH discovered on v3 by a later refresh
//	base-1d+2h   VEX "not_affected" for v3 CVE-A ingested (vex_timestamp base-2d), the winning statement
//
// v3 CVE-D is stored twice, a stale row and its replacement, with merges
// stopped: only FINAL makes it count once.
type trendFixture struct {
	project, cluster    string
	v1, v2, v3, other   string
	base                time.Time
	otherProj, otherClu string
}

func insertTrendFixture(t *testing.T, c *Client) trendFixture {
	t.Helper()
	ctx := context.Background()
	suffix := uuid.New().String()[:8]
	base := time.Now().UTC().Truncate(24 * time.Hour)
	f := trendFixture{
		project: "fx-trend-" + suffix, cluster: "fx-trend-cluster-" + suffix,
		otherProj: "fx-trend-other-" + suffix, otherClu: "fx-trend-other-cluster-" + suffix,
		v1: uuid.New().String(), v2: uuid.New().String(), v3: uuid.New().String(), other: uuid.New().String(),
		base: base,
	}
	at := func(days, hours int) time.Time {
		return base.AddDate(0, 0, days).Add(time.Duration(hours) * time.Hour)
	}

	t.Cleanup(func() {
		ids := []string{f.v1, f.v2, f.v3, f.other}
		for _, table := range []string{"sboms", "sbom_packages", "vulnerabilities", "license_compliance", "vex_statements"} {
			if err := c.Conn.Exec(ctx,
				fmt.Sprintf("ALTER TABLE %s DELETE WHERE toString(sbom_id) IN (?) SETTINGS mutations_sync = 1", table), ids); err != nil {
				t.Errorf("cleanup %s: %v", table, err)
			}
		}
	})

	// The stale CVE-D row below must stay unmerged until the queries ran.
	// Mutations wait for merges too, so START runs before the DELETEs above:
	// cleanups run last registered first.
	if err := c.Conn.Exec(ctx, "SYSTEM STOP MERGES vulnerabilities"); err != nil {
		t.Fatalf("stop merges: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Conn.Exec(ctx, "SYSTEM START MERGES vulnerabilities"); err != nil {
			t.Errorf("start merges: %v", err)
		}
	})

	exec := func(what, query string, args ...any) {
		t.Helper()
		if err := c.Conn.Exec(ctx, query, args...); err != nil {
			t.Fatalf("insert %s: %v", what, err)
		}
	}
	sbom := func(id, project, cluster, version string, ingested time.Time) {
		hash := (id + suffix + "0000000000000000000000000000000000000000000000000000000000000000")[:64]
		exec("sbom", `
			INSERT INTO sboms (ingested_at, sbom_id, source_file, spdx_version, document_name,
				document_namespace, sha256_hash, creation_date, creator_tools,
				cluster, namespace, project, source_repo, source_ref, document_version, tags)
			VALUES (?, ?, ?, 'SPDX-2.3', ?, '', ?, ?, [], ?, '', ?, '', '', ?, [])`,
			ingested, id, "fixtures/"+project+"/"+version+".spdx.json", project+" "+version,
			hash, ingested, cluster, project, version)
		exec("packages", `
			INSERT INTO sbom_packages (ingested_at, sbom_id, source_file, package_spdx_ids,
				package_names, package_versions, package_purls, package_licenses,
				rel_source_indices, rel_target_indices, rel_types, cluster, namespace, project)
			VALUES (?, ?, '', ['p1', 'p2', 'p3'], ['a', 'b', 'c'], ['1', '1', '1'], [], ['MIT', 'MIT', 'MIT'],
				[], [], [], ?, '', ?)`,
			ingested, id, cluster, project)
	}
	vuln := func(id, purl, vulnID, severity string, discovered time.Time) {
		exec("vulnerability", `
			INSERT INTO vulnerabilities (discovered_at, sbom_id, source_file, purl, vuln_id,
				severity, summary, affected_versions, fixed_version, osv_json, aliases,
				cluster, namespace, project)
			VALUES (?, ?, '', ?, ?, ?, 'fixture', [], '', '{}', [], '', '', '')`,
			discovered, id, purl, vulnID, severity)
	}
	violations := func(id string, n int) {
		pkgs := make([]string, n)
		for i := range pkgs {
			pkgs[i] = fmt.Sprintf("pkg:generic/gpl-%d@1", i)
		}
		exec("license compliance", `
			INSERT INTO license_compliance (checked_at, sbom_id, source_file, license_id, category,
				package_count, non_compliant_packages, exempted_packages, exemption_reason,
				cluster, namespace, project)
			VALUES (?, ?, '', 'GPL-3.0-only', 'copyleft', ?, ?, [], '', '', '', '')`,
			base, id, n, pkgs)
	}
	vex := func(id, purl, vulnID, status string, vexTimestamp, ingested time.Time) {
		exec("vex statement", `
			INSERT INTO vex_statements (ingested_at, vex_id, document_id, source_file, product_purl,
				vuln_id, status, justification, vex_timestamp, sbom_id)
			VALUES (?, ?, 'fx-doc', 'fx.openvex.json', ?, ?, ?, '', ?, ?)`,
			ingested, uuid.New().String(), purl, vulnID, status, vexTimestamp, id)
	}

	sbom(f.v1, f.project, f.cluster, "1.0.0", at(-10, 1))
	vuln(f.v1, "pkg:npm/a@1.0", "CVE-A", "HIGH", at(-10, 1))
	vuln(f.v1, "pkg:npm/b@1.0", "CVE-B", "MEDIUM", at(-10, 1))
	vuln(f.v1, "pkg:npm/c@1.0", "CVE-C", "LOW", at(-10, 1))
	violations(f.v1, 2)

	sbom(f.v2, f.project, f.cluster, "1.1.0", at(-6, 1))
	vuln(f.v2, "pkg:npm/a@1.1", "CVE-A", "HIGH", at(-6, 1))
	vuln(f.v2, "pkg:npm/c@1.0", "CVE-C", "LOW", at(-6, 1))
	vuln(f.v2, "pkg:npm/d@2.0", "CVE-D", "CRITICAL", at(-6, 1))
	violations(f.v2, 1)

	sbom(f.other, f.otherProj, f.otherClu, "9.0.0", at(-5, 1))
	vuln(f.other, "pkg:npm/x@1.0", "CVE-X", "CRITICAL", at(-5, 1))
	violations(f.other, 5)

	sbom(f.v3, f.project, f.cluster, "1.2.0", at(-2, 1))
	vuln(f.v3, "pkg:npm/a@1.2", "CVE-A", "HIGH", at(-2, 1))
	vuln(f.v3, "pkg:npm/d@2.0", "CVE-D", "CRITICAL", at(-2, 0)) // stale row
	vuln(f.v3, "pkg:npm/d@2.0", "CVE-D", "CRITICAL", at(-2, 1)) // its replacement
	vuln(f.v3, "pkg:npm/e@1.0", "CVE-E", "HIGH", at(-1, 1))
	vex(f.v3, "pkg:npm/a@1.2", "CVE-A", "affected", at(-3, 0), at(-2, 2))
	vex(f.v3, "pkg:npm/a@1.2", "CVE-A", "not_affected", at(-2, 0), at(-1, 2))

	// The FINAL case only proves something while the stale row is unmerged.
	var rows uint64
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM vulnerabilities WHERE sbom_id = ? AND vuln_id = 'CVE-D'", f.v3).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 2 {
		t.Fatalf("fixture: v3 CVE-D has %d raw rows, want 2 (stale + replacement)", rows)
	}
	return f
}

func TestTrendSeriesAgainstClickHouse(t *testing.T) {
	c := testClient(t)
	f := insertTrendFixture(t, c)
	day := func(n int) time.Time { return f.base.AddDate(0, 0, n) }

	starts := []time.Time{day(-10), day(-6), day(-2), day(-1)}
	got, err := c.QueryTrend(context.Background(), VulnFilter{Clusters: []string{f.cluster}}, starts, day(1))
	if err != nil {
		t.Fatal(err)
	}
	rfc := func(t time.Time) string { return t.Format(time.RFC3339) }
	want := []dto.TrendPoint{
		// v1 is the latest version: its three findings and two violations.
		{Start: rfc(day(-10)), End: rfc(day(-6)), SBOMsIngested: 1,
			Findings: sev(3, 0, 1, 1, 1), LicenseViolations: 2},
		// v2 replaced v1. The other cluster's SBOM is out of scope.
		{Start: rfc(day(-6)), End: rfc(day(-2)), SBOMsIngested: 1,
			Findings: sev(3, 1, 1, 0, 1), LicenseViolations: 1},
		// v3 replaced v2. CVE-D counts once. CVE-E is not discovered yet and
		// the not_affected statement is not ingested yet.
		{Start: rfc(day(-2)), End: rfc(day(-1)), SBOMsIngested: 1,
			Findings: sev(2, 1, 1, 0, 0)},
		// CVE-E is discovered; CVE-A is suppressed by the winning statement.
		{Start: rfc(day(-1)), End: rfc(day(1)),
			Findings: sev(2, 1, 1, 0, 0), SuppressedByVEX: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("QueryTrend =\n%+v\nwant\n%+v", got, want)
	}

	// Without a filter the other project is in the series too.
	all, err := c.QueryTrend(context.Background(), VulnFilter{Projects: []string{f.project, f.otherProj}}, starts, day(1))
	if err != nil {
		t.Fatal(err)
	}
	if all[1].SBOMsIngested != 2 || all[1].Findings.Critical != 2 || all[1].LicenseViolations != 6 {
		t.Errorf("both projects, bucket 1 = %+v", all[1])
	}
}

func TestProjectTrendAgainstClickHouse(t *testing.T) {
	c := testClient(t)
	f := insertTrendFixture(t, c)
	got, err := c.QueryProjectTrend(context.Background(), f.project)
	if err != nil {
		t.Fatal(err)
	}
	at := func(days int) string { return f.base.AddDate(0, 0, days).Add(time.Hour).Format(time.RFC3339) }
	want := &dto.ProjectTrend{Project: f.project, Points: []dto.ProjectTrendPoint{
		{SBOMID: f.v1, Version: "1.0.0", IngestedAt: at(-10), Packages: 3,
			Findings: sev(3, 0, 1, 1, 1), LicenseViolations: 2},
		// CVE-D is new, CVE-B is fixed. CVE-A on a@1.1 is the same finding
		// as on a@1.0: neither new nor fixed.
		{SBOMID: f.v2, Version: "1.1.0", IngestedAt: at(-6), Packages: 3,
			Findings: sev(3, 1, 1, 0, 1), New: 1, Fixed: 1, LicenseViolations: 1},
		// CVE-E is new. CVE-C is fixed by the upgrade, CVE-A by VEX. CVE-D
		// counts once.
		{SBOMID: f.v3, Version: "1.2.0", IngestedAt: at(-2), Packages: 3,
			Findings: sev(2, 1, 1, 0, 0), SuppressedByVEX: 1, New: 1, Fixed: 2},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("QueryProjectTrend =\n%+v\nwant\n%+v", got, want)
	}
}

package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestDashboardCountsRescanOnce(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sbomID := uuid.New().String()
	cluster := "fx-rescan-" + sbomID
	hash := strings.Repeat(strings.ReplaceAll(sbomID, "-", ""), 2)
	first := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	rescan := first.Add(30 * time.Minute)
	tables := []string{"sboms", "sbom_packages", "vulnerabilities", "license_compliance"}

	exec := func(what, query string, args ...any) {
		t.Helper()
		if err := c.Conn.Exec(ctx, query, args...); err != nil {
			t.Fatalf("insert %s fixture: %v", what, err)
		}
	}
	t.Cleanup(func() {
		for _, table := range tables {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err := c.Conn.Exec(cleanupCtx,
				fmt.Sprintf("ALTER TABLE %s DELETE WHERE toString(sbom_id) = ? SETTINGS mutations_sync = 1", table), sbomID)
			cancel()
			if err != nil {
				t.Errorf("cleanup %s fixture: %v", table, err)
			}
		}
	})
	// Keep the two versions in separate parts. Cleanups run in reverse order,
	// so merges restart before the DELETE above, which needs them.
	for _, table := range tables {
		if err := c.Conn.Exec(ctx, "SYSTEM STOP MERGES "+table); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := c.Conn.Exec(cleanupCtx, "SYSTEM START MERGES "+table); err != nil {
				t.Errorf("restart merges for %s: %v", table, err)
			}
		})
	}

	for _, v := range []struct {
		at          time.Time
		packages    []string
		severityA   string
		gplCount    uint32
		gplExempted []string
	}{
		{
			at:          first,
			packages:    []string{"a", "b", "c"},
			severityA:   "HIGH",
			gplCount:    4,
			gplExempted: []string{"a"},
		},
		{
			at:          rescan,
			packages:    []string{"a", "b", "c", "d", "e"},
			severityA:   "LOW",
			gplCount:    6,
			gplExempted: []string{"a", "b"},
		},
	} {
		purls := make([]string, len(v.packages))
		for i, p := range v.packages {
			purls[i] = "pkg:npm/" + p + "@1.0.0"
		}
		exec("sbom", `
			INSERT INTO sboms (ingested_at, sbom_id, source_file, spdx_version, document_name,
				document_namespace, sha256_hash, creation_date, creator_tools, cluster)
			VALUES (?, ?, ?, 'SPDX-2.3', ?, '', ?, ?, [], ?)`,
			v.at, sbomID, "fixtures/"+cluster+".spdx.json", cluster, hash, v.at, cluster)
		exec("packages", `
			INSERT INTO sbom_packages (ingested_at, sbom_id, source_file, package_spdx_ids,
				package_names, package_versions, package_purls, package_licenses)
			VALUES (?, ?, '', ?, ?, ?, ?, ?)`,
			v.at, sbomID, v.packages, v.packages, make([]string, len(v.packages)), purls, make([]string, len(v.packages)))
		exec("vulnerabilities", `
			INSERT INTO vulnerabilities (discovered_at, sbom_id, source_file, purl, vuln_id,
				severity, summary, affected_versions, fixed_version, osv_json, dependency_depth)
			VALUES (?, ?, '', 'pkg:npm/a@1.0.0', 'CVE-2026-0001', ?, '', [], '', '{}', 1),
			       (?, ?, '', 'pkg:npm/b@1.0.0', 'CVE-2026-0002', 'CRITICAL', '', [], '', '{}', 2),
			       (?, ?, '', 'pkg:npm/c@1.0.0', 'CVE-2026-0003', 'UNKNOWN', '', [], '', '{}', 65535)`,
			v.at, sbomID, v.severityA, v.at, sbomID, v.at, sbomID)
		exec("license", `
			INSERT INTO license_compliance (checked_at, sbom_id, source_file, license_id, category,
				package_count, non_compliant_packages, exempted_packages)
			VALUES (?, ?, '', 'GPL-3.0-only', 'copyleft', ?, [], ?),
			       (?, ?, '', 'MIT', 'permissive', 10, [], [])`,
			v.at, sbomID, v.gplCount, v.gplExempted, v.at, sbomID)
	}

	stats, err := c.QueryDashboardStats(ctx, VulnFilter{Clusters: []string{cluster}})
	if err != nil {
		t.Fatalf("QueryDashboardStats: %v", err)
	}

	for table, want := range map[string]uint64{"sboms": 2, "sbom_packages": 2, "vulnerabilities": 6, "license_compliance": 4} {
		var rows uint64
		if err := c.Conn.QueryRow(ctx,
			fmt.Sprintf("SELECT count() FROM %s WHERE toString(sbom_id) = ?", table), sbomID).Scan(&rows); err != nil {
			t.Fatalf("count %s rows: %v", table, err)
		}
		if rows != want {
			t.Fatalf("%s has %d rows, want both versions unmerged (%d)", table, rows, want)
		}
	}

	if stats.TotalSBOMs != 1 || stats.TotalPackages != 5 {
		t.Errorf("sboms %d packages %d, want 1 and 5 (the re-scan only)", stats.TotalSBOMs, stats.TotalPackages)
	}
	if stats.TotalVulnerabilities != 3 || stats.CriticalVulns != 1 || stats.LowVulns != 1 || stats.HighVulns != 0 {
		t.Errorf("vulnerabilities total %d critical %d high %d low %d, want 3/1/0/1",
			stats.TotalVulnerabilities, stats.CriticalVulns, stats.HighVulns, stats.LowVulns)
	}
	if stats.ExemptedPackages != 2 || stats.LicenseBreakdown["copyleft"] != 4 || stats.LicenseBreakdown["permissive"] != 10 {
		t.Errorf("exempted %d breakdown %v, want 2 exempted, copyleft 6-2=4, permissive 10",
			stats.ExemptedPackages, stats.LicenseBreakdown)
	}
}

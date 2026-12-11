package clickhouse

import (
	"context"
	"fmt"
	"maps"
	"math/rand"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestVulnerabilityOwnershipFilter checks the #459 filters against a real
// server: ownership comes from sboms, values within a field are ORed and
// fields are ANDed, and the count matches the rows.
func TestVulnerabilityOwnershipFilter(t *testing.T) {
	c := testClient(t)
	a := insertAliasFixture(t, c)
	b := insertAliasFixture(t, c)
	ctx := context.Background()

	for _, tc := range []struct {
		name string
		f    VulnFilter
		want []string
	}{
		{"one project", VulnFilter{Projects: []string{a.project}}, []string{a.goID}},
		{"OR within a field", VulnFilter{Projects: []string{a.project, b.project}}, []string{a.goID, b.goID}},
		{"parent members", VulnFilter{ParentMembers: []string{b.project}}, []string{b.goID}},
		{"AND across fields", VulnFilter{Projects: []string{a.project}, ParentMembers: []string{b.project}}, nil},
		{"cluster", VulnFilter{Clusters: []string{a.cluster}}, []string{a.goID}},
		{"namespace", VulnFilter{Namespaces: []string{b.namespace}}, []string{b.goID}},
		{"tag", VulnFilter{Tags: []string{a.tag, b.tag}}, []string{a.goID, b.goID}},
		{"cluster mismatch", VulnFilter{Projects: []string{a.project}, Clusters: []string{"no-such-cluster"}}, nil},
		{"namespace mismatch", VulnFilter{Projects: []string{a.project}, Namespaces: []string{"no-such-ns"}}, nil},
		{"tag mismatch", VulnFilter{Projects: []string{a.project}, Tags: []string{"no-such-tag"}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := c.QueryVulnerabilities(ctx, 1, 50, "", tc.f)
			if err != nil {
				t.Fatalf("QueryVulnerabilities: %v", err)
			}
			got := map[string]bool{}
			for _, it := range resp.Data {
				got[it.VulnID] = true
			}
			if len(got) != len(tc.want) || resp.Total != uint64(len(resp.Data)) {
				t.Fatalf("got %v (total %d), want %v", got, resp.Total, tc.want)
			}
			for _, id := range tc.want {
				if !got[id] {
					t.Fatalf("missing %s in %v", id, got)
				}
			}

			cur, err := c.StreamVulnerabilities(ctx, "direct", tc.f)
			if err != nil {
				t.Fatalf("StreamVulnerabilities with scope and filter: %v", err)
			}
			for cur.Next() {
			}
			if err := cur.Err(); err != nil {
				t.Fatalf("cursor: %v", err)
			}
			_ = cur.Close()
		})
	}
}

// TestAffectedProjectsAndDashboardOwnership covers parts 3 and 4 of #459:
// affected-project rows carry the SBOM's cluster and namespace and honour the
// filter, and a filtered dashboard counts only the matching SBOMs.
func TestAffectedProjectsAndDashboardOwnership(t *testing.T) {
	c := testClient(t)
	a := insertAliasFixture(t, c)
	b := insertAliasFixture(t, c)
	ctx := context.Background()

	rows, err := c.QueryAffectedProjectsByCVE(ctx, a.goID, VulnFilter{})
	if err != nil {
		t.Fatalf("QueryAffectedProjectsByCVE: %v", err)
	}
	if len(rows) != 1 || rows[0].Cluster != a.cluster || rows[0].Namespace != a.namespace {
		t.Fatalf("rows = %+v, want cluster %s namespace %s", rows, a.cluster, a.namespace)
	}
	if rows, err := c.QueryAffectedProjectsByCVE(ctx, a.goID, VulnFilter{Clusters: []string{b.cluster}}); err != nil || len(rows) != 0 {
		t.Fatalf("other cluster: rows = %+v, err %v", rows, err)
	}

	stats, err := c.QueryDashboardStats(ctx, VulnFilter{Clusters: []string{a.cluster, b.cluster}})
	if err != nil {
		t.Fatalf("QueryDashboardStats: %v", err)
	}
	// Each fixture: one SBOM, one package, one HIGH finding suppressed by VEX.
	if stats.TotalSBOMs != 2 || stats.TotalPackages != 2 || stats.TotalVulnerabilities != 2 ||
		stats.HighVulns != 2 || stats.SuppressedByVEX != 2 || stats.EffectiveVulnerabilities != 0 {
		t.Fatalf("filtered dashboard = %+v", stats)
	}
}

// origin_breakdown is part of the dashboard response, so it must be scoped by
// the same filter as total_sboms. It used to count every SBOM of the instance,
// whatever the request filtered on (#455, #459).
func TestDashboardOriginBreakdownSeeded(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	n := rand.Intn(900000) + 100000
	clusterA := fmt.Sprintf("fx-origin-a-%d", n)
	clusterB := fmt.Sprintf("fx-origin-b-%d", n)
	now := time.Now().UTC().Truncate(time.Second)

	var ids []string
	for i, sb := range []struct{ cluster, origin string }{
		{clusterA, "ci"},
		{clusterA, "vendor"},
		{clusterA, ""},
		{clusterB, "ci"},
		{clusterB, "registry"},
	} {
		id := uuid.New().String()
		ids = append(ids, id)
		name := fmt.Sprintf("fx-origin-%d-%d", n, i)
		if err := c.Conn.Exec(ctx, `
			INSERT INTO sboms (ingested_at, sbom_id, source_file, spdx_version, document_name,
				document_namespace, sha256_hash, creation_date, creator_tools,
				cluster, namespace, project, source_repo, source_ref, document_version, tags, origin)
			VALUES (?, ?, ?, 'SPDX-2.3', ?, '', ?, ?, [], ?, '', ?, '', '', '1.0.0', [], ?)`,
			now, id, "fixtures/"+name+".spdx.json", name, fmt.Sprintf("%064d", n*10+i), now,
			sb.cluster, name, sb.origin); err != nil {
			t.Fatalf("insert sbom fixture: %v", err)
		}
	}
	t.Cleanup(func() {
		for _, id := range ids {
			_ = c.Conn.Exec(ctx, "ALTER TABLE sboms DELETE WHERE toString(sbom_id) = ? SETTINGS mutations_sync = 1", id)
		}
	})

	for _, tc := range []struct {
		name      string
		f         VulnFilter
		wantSBOMs uint64
		want      map[string]uint64
	}{
		{"one cluster", VulnFilter{Clusters: []string{clusterA}}, 3, map[string]uint64{"ci": 1, "vendor": 1}},
		{"both clusters", VulnFilter{Clusters: []string{clusterA, clusterB}}, 5, map[string]uint64{"ci": 2, "vendor": 1, "registry": 1}},
		{"cluster and origin", VulnFilter{Clusters: []string{clusterB}, Origin: "registry"}, 1, map[string]uint64{"registry": 1}},
		{"no match", VulnFilter{Clusters: []string{"no-such-cluster"}}, 0, map[string]uint64{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stats, err := c.QueryDashboardStats(ctx, tc.f)
			if err != nil {
				t.Fatalf("QueryDashboardStats: %v", err)
			}
			if stats.TotalSBOMs != tc.wantSBOMs {
				t.Fatalf("total_sboms = %d, want %d", stats.TotalSBOMs, tc.wantSBOMs)
			}
			if !maps.Equal(stats.OriginBreakdown, tc.want) {
				t.Fatalf("origin_breakdown = %v, want %v", stats.OriginBreakdown, tc.want)
			}
		})
	}
}

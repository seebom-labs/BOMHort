package clickhouse

// Integration test of the upstream alias backfill queries (#882) against a
// real ClickHouse instance. Skipped without CLICKHOUSE_HOST like the other
// query tests.

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestUpstreamBackfillKeysAndRewriteSeeded(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	n := rand.Intn(900000) + 100000
	sbomID := uuid.New()
	sourceFile := fmt.Sprintf("upstream-%d.cdx.json", n)
	discovered := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	purl := fmt.Sprintf("pkg:deb/debian/libc6-%d@2.36-9+deb12u1?distro=debian-12", n)

	row := func(vulnID, source string, aliases ...string) models.Vulnerability {
		if aliases == nil {
			aliases = []string{}
		}
		return models.Vulnerability{
			DiscoveredAt: discovered, SBOMID: sbomID, SourceFile: sourceFile,
			PURL: purl, VulnID: vulnID, Severity: "HIGH", Summary: vulnID,
			AffectedVersions: []string{}, FixedVersion: "2.36-9+deb12u3",
			Aliases: aliases, CWEIDs: []string{}, DependencyDepth: 1,
			AdvisorySource: source, OSVJSON: `{"id":"` + vulnID + `"}`,
		}
	}
	debian := fmt.Sprintf("DEBIAN-CVE-2098-%d", n)
	dsa := fmt.Sprintf("DSA-%d-1", n)
	emptyJSON := row(debian, "osv")
	emptyJSON.OSVJSON = ""
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{
		emptyJSON,
		row(dsa, "osv"),
		row(fmt.Sprintf("GHSA-%d", n), "osv", fmt.Sprintf("CVE-2098-%d", n)), // has its CVE
		row(fmt.Sprintf("CVE-2097-%d", n), "osv"),                            // is a CVE
		row(fmt.Sprintf("FEED-%d", n), "debian-feed"),                        // a feed's finding is a candidate too
		row(fmt.Sprintf("PRIV-%d", n), "private"),                            // a private advisory never is
	}); err != nil {
		t.Fatalf("InsertVulnerabilities: %v", err)
	}

	start := &CVSSBackfillKey{SBOMID: sbomID}
	ours := func(keys []CVSSBackfillKey) []string {
		var ids []string
		for _, k := range keys {
			if k.SBOMID == sbomID {
				ids = append(ids, k.VulnID)
			}
		}
		return ids
	}
	keys, err := c.QueryUpstreamBackfillKeysPage(ctx, start, 10)
	if err != nil {
		t.Fatalf("QueryUpstreamBackfillKeysPage: %v", err)
	}
	feed := fmt.Sprintf("FEED-%d", n)
	if got, want := ours(keys), []string{debian, dsa, feed}; !slices.Equal(got, want) {
		t.Fatalf("candidates = %v, want %v", got, want)
	}

	// The cursor pages strictly after the last key.
	page, err := c.QueryUpstreamBackfillKeysPage(ctx, start, 1)
	if err != nil || len(page) != 1 || page[0].VulnID != debian {
		t.Fatalf("first page = %+v, %v; want %s", page, err, debian)
	}
	page, err = c.QueryUpstreamBackfillKeysPage(ctx, &page[0], 1)
	if err != nil || len(page) != 1 || page[0].VulnID != dsa {
		t.Fatalf("second page = %+v, %v; want %s", page, err, dsa)
	}

	// Rewriting the aliases replaces the rows and keeps discovered_at, so the
	// SLA clock does not restart; the rows then leave the candidate set.
	rows, err := c.QueryVulnerabilitiesByKeys(ctx, keys[:2])
	if err != nil || len(rows) != 2 {
		t.Fatalf("QueryVulnerabilitiesByKeys = %d rows, %v", len(rows), err)
	}
	for i := range rows {
		rows[i].Aliases = []string{fmt.Sprintf("CVE-2098-%d", n)}
	}
	if err := c.InsertVulnerabilities(ctx, rows); err != nil {
		t.Fatalf("re-insert: %v", err)
	}
	var count uint64
	var minDiscovered time.Time
	if err := c.Conn.QueryRow(ctx, `
		SELECT count(), min(discovered_at) FROM vulnerabilities FINAL
		WHERE sbom_id = ? AND vuln_id IN (?, ?) AND has(aliases, ?)`,
		sbomID, debian, dsa, fmt.Sprintf("CVE-2098-%d", n)).Scan(&count, &minDiscovered); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if count != 2 || !minDiscovered.Equal(discovered) {
		t.Fatalf("rewritten rows = %d, discovered_at = %v; want 2 rows at %v", count, minDiscovered, discovered)
	}
	keys, err = c.QueryUpstreamBackfillKeysPage(ctx, start, 10)
	if err != nil {
		t.Fatalf("QueryUpstreamBackfillKeysPage after rewrite: %v", err)
	}
	if got, want := ours(keys), []string{feed}; !slices.Equal(got, want) {
		t.Fatalf("candidates after rewrite = %v, want %v", got, want)
	}
}

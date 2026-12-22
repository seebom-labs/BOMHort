package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoLibraryCountsMatchSBOMViewIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	purl := "pkg:generic/test@" + uuid.NewString()
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	for _, id := range ids {
		if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{
			{DiscoveredAt: now, SBOMID: id, PURL: purl, VulnID: "GHSA-test-a", Aliases: []string{"CVE-2099-1111"}, Severity: "HIGH"},
			{DiscoveredAt: now, SBOMID: id, PURL: purl, VulnID: "CVE-2099-2222", Severity: "MEDIUM"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []struct {
		id      uuid.UUID
		product string
		vuln    string
		status  string
		at      time.Time
	}{
		{ids[0], purl, "CVE-2099-1111", "not_affected", now},
		{ids[1], "*", "CVE-2099-2222", "not_affected", now},
		{ids[1], "*", "CVE-2099-2222", "affected", now.Add(time.Second)},
		{ids[2], "pkg:generic/other", "CVE-2099-2222", "not_affected", now},
	} {
		if err := c.Conn.Exec(ctx, `INSERT INTO vex_statements (ingested_at, vex_id, document_id, source_file,
			product_purl, vuln_id, status, justification, vex_timestamp, sbom_id)
			VALUES (?, ?, 'fixture', 'fixture.json', ?, ?, ?, '', ?, ?)`,
			now, uuid.New(), v.product, v.vuln, v.status, v.at, v.id); err != nil {
			t.Fatal(err)
		}
	}
	strings := []string{ids[0].String(), ids[1].String(), ids[2].String()}
	counts, err := c.cryptoLibraryVulnerabilityCounts(ctx, strings)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range strings {
		vulns, err := c.QuerySBOMVulnerabilities(ctx, id, "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		var want uint64
		for _, vuln := range vulns {
			if vuln.PURL == purl && vuln.VEXStatus != "not_affected" {
				want++
			}
		}
		if got := counts[id][purl]; got != want {
			t.Errorf("%s: batched=%d SBOM view=%d", id, got, want)
		}
	}
	if counts[strings[0]][purl] != 1 || counts[strings[1]][purl] != 2 || counts[strings[2]][purl] != 2 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
}

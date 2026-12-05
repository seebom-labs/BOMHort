package clickhouse

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/cvelist"
)

func TestCVERecordsOnFindingsSeeded(t *testing.T) {
	c := testClient(t)
	f := insertAliasFixture(t, c)
	ctx := context.Background()

	mod := time.Now().UTC().Truncate(time.Millisecond)
	ssvcTS := mod.Add(-1 * time.Hour)
	rec := cvelist.Record{
		CVEID:               f.cveID,
		State:               "PUBLISHED",
		CNACVSSScore:        7.5,
		CNACVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		CNACVSSVersion:      "3.1",
		ADPCVSSScore:        5.3,
		ADPCVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
		ADPCVSSVersion:      "3.1",
		SSVCExploitation:    "active",
		SSVCAutomatable:     "yes",
		SSVCTechnicalImpact: "total",
		SSVCTimestamp:       ssvcTS,
		CWEIDs:              []string{"CWE-1333", "CWE-405"},
		AffectedPURLs:       []string{"pkg:golang/golang.org/x/net"},
		Modified:            mod,
	}
	if err := c.InsertCVERecords(ctx, []cvelist.Record{rec}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Conn.Exec(ctx, "ALTER TABLE cve_records DELETE WHERE cve_id = ? SETTINGS mutations_sync = 1", f.cveID)
	})

	stats, err := c.CVERecordStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Count == 0 || stats.MaxModified.Before(mod) {
		t.Errorf("CVERecordStats = %+v, want count > 0 and MaxModified >= %v", stats, mod)
	}

	vulns, err := c.QuerySBOMVulnerabilities(ctx, f.sbomID, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(vulns))
	}
	if vulns[0].SSVCDecision != "Act" || vulns[0].SSVCExploitation != "active" || vulns[0].SSVCTimestamp == "" {
		t.Errorf("unexpected SSVC enrichment on SBOM vuln: %+v", vulns[0])
	}
	if !slices.Equal(vulns[0].CWEIDs, []string{"CWE-1333", "CWE-405"}) {
		t.Errorf("CWEIDs = %v, want fallback CWEs", vulns[0].CWEIDs)
	}
	if vulns[0].CVSSSource != "cna" || vulns[0].CVSSScore == nil || *vulns[0].CVSSScore != 7.5 {
		t.Errorf("CVSS = (%q, %v), want cna / 7.5", vulns[0].CVSSSource, vulns[0].CVSSScore)
	}

	projectVulns, err := c.QueryProjectVulnerabilities(ctx, f.project, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(projectVulns) != 1 || projectVulns[0].SSVCDecision != "Act" {
		t.Errorf("project listing SSVC mismatch: %+v", projectVulns)
	}

	filtered, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{Projects: []string{f.project}, SSVCExploitation: "active"})
	if err != nil {
		t.Fatal(err)
	}
	if filtered.Total != 1 || len(filtered.Data) != 1 || filtered.Data[0].SSVCDecision != "Act" {
		t.Errorf("?ssvc_exploitation=active: total=%d data=%+v", filtered.Total, filtered.Data)
	}

	empty, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{Projects: []string{f.project}, SSVCExploitation: "poc"})
	if err != nil {
		t.Fatal(err)
	}
	if empty.Total != 0 {
		t.Errorf("?ssvc_exploitation=poc expected 0 results, got %d", empty.Total)
	}
}

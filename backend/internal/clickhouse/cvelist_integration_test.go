package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/cvelist"
)

func TestCVERecordsOnFindings(t *testing.T) {
	c := testClient(t)
	f := insertAliasFixture(t, c)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)
	ssvcTS := now.Add(-24 * time.Hour)
	if err := c.InsertCVERecords(ctx, []cvelist.Record{{
		CVEID:               f.cveID,
		CNACVSS:             9.1,
		CNACVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		CNACVSSVersion:      "3.1",
		ADPCVSS:             9.8,
		SSVCExploitation:    "active",
		SSVCAutomatable:     "yes",
		SSVCTechnicalImpact: "total",
		SSVCTimestamp:       ssvcTS,
		CWEIDs:              []string{"CWE-79"},
		AffectedPURLs:       []string{"pkg:golang/example.com/foo@v1.0.0"},
		Modified:            now,
	}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Conn.Exec(ctx, "ALTER TABLE cve_records DELETE WHERE cve_id = ? SETTINGS mutations_sync = 1", f.cveID)
	})

	latest, err := c.LatestCVEModified(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if latest.IsZero() {
		t.Fatal("expected non-zero LatestCVEModified")
	}

	vulns, err := c.QuerySBOMVulnerabilities(ctx, f.sbomID, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 || vulns[0].SSVCExploitation != "active" || vulns[0].SSVCAutomatable != "yes" || vulns[0].SSVCTechnicalImpact != "total" {
		t.Fatalf("finding %s (alias %s) missing SSVC fields: %+v", f.goID, f.cveID, vulns)
	}
	if vulns[0].SSVCTimestamp != ssvcTS.Format(time.RFC3339) {
		t.Errorf("SSVCTimestamp = %q, want %q", vulns[0].SSVCTimestamp, ssvcTS.Format(time.RFC3339))
	}
	if vulns[0].CVSSScore != 9.1 || vulns[0].CVSSSource != "cna" {
		t.Errorf("CVSS = %v (%q), want 9.1 (cna)", vulns[0].CVSSScore, vulns[0].CVSSSource)
	}

	project, err := c.QueryProjectVulnerabilities(ctx, f.project, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(project) != 1 || project[0].SSVCExploitation != "active" {
		t.Errorf("project listing: %+v", project)
	}

	filtered, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{Projects: []string{f.project}, SSVCExploitation: "active"})
	if err != nil {
		t.Fatal(err)
	}
	if filtered.Total != 1 || len(filtered.Data) != 1 || filtered.Data[0].SSVCExploitation != "active" {
		t.Errorf("?ssvc_exploitation=active: total %d, %+v", filtered.Total, filtered.Data)
	}

	noneFiltered, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{Projects: []string{f.project}, SSVCExploitation: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if noneFiltered.Total != 0 {
		t.Errorf("?ssvc_exploitation=none: total %d, want 0", noneFiltered.Total)
	}
}

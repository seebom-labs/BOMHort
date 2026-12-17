package clickhouse

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/kev"
	"github.com/seebom-labs/bomhort/backend/internal/remediation"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestKEVRemediationSeeded exercises the query-time API paths against a disposable ClickHouse database.
func TestKEVRemediationSeeded(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	previous := remediation.GetPolicy()
	remediation.SetPolicy(remediation.DefaultPolicy())
	t.Cleanup(func() { remediation.SetPolicy(previous) })

	sbomID := uuid.New()
	project := "kev-sla-it-" + sbomID.String()[:8]
	source := "integration-test/" + project + ".spdx.json"
	kevSource1, kevSource2 := project+"-a", project+"-b"
	now := time.Now().UTC().Truncate(time.Second)
	yesterday := now.AddDate(0, 0, -1).Truncate(24 * time.Hour)
	tomorrow := now.AddDate(0, 0, 1).Truncate(24 * time.Hour)
	late := now.AddDate(0, 0, 40).Truncate(24 * time.Hour)
	t.Cleanup(func() {
		for _, table := range []string{"sboms", "vulnerabilities"} {
			_ = c.Conn.Exec(context.Background(), "ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", sbomID)
		}
		_ = c.Conn.Exec(context.Background(), "ALTER TABLE vex_statements DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", sbomID.String())
		_ = c.Conn.Exec(context.Background(), "ALTER TABLE kev_catalog DELETE WHERE source IN (?, ?) SETTINGS mutations_sync = 1", kevSource1, kevSource2)
	})

	if err := c.InsertSBOM(ctx, &models.SBOM{
		IngestedAt: now, SBOMID: sbomID, SourceFile: source, SPDXVersion: "SPDX-2.3",
		DocumentName: project, Project: project, SHA256Hash: uuid.NewString(), CreationDate: now,
	}); err != nil {
		t.Fatal(err)
	}
	findings := []models.Vulnerability{
		{SBOMID: sbomID, SourceFile: source, Project: project, VulnID: "GHSA-889-early", Aliases: []string{"CVE-2099-88901"}, Severity: "CRITICAL", PURL: "pkg:golang/example.com/early@v1", DiscoveredAt: now.AddDate(0, 0, -5)},
		{SBOMID: sbomID, SourceFile: source, Project: project, VulnID: "CVE-2099-88902", Severity: "CRITICAL", PURL: "pkg:golang/example.com/late@v1", DiscoveredAt: now.AddDate(0, 0, -5)},
		{SBOMID: sbomID, SourceFile: source, Project: project, VulnID: "CVE-2099-88903", Severity: "CRITICAL", PURL: "pkg:golang/example.com/private@v1", DiscoveredAt: now.AddDate(0, 0, -5)},
		{SBOMID: sbomID, SourceFile: source, Project: project, VulnID: "CVE-2099-88904", Severity: "CRITICAL", PURL: "pkg:golang/example.com/soon@v1", DiscoveredAt: now.AddDate(0, 0, -5)},
		{SBOMID: sbomID, SourceFile: source, Project: project, VulnID: "GHSA-889-grace", Aliases: []string{"CVE-2099-99999", " cve-2099-88905 "}, Severity: "CRITICAL", PURL: "pkg:golang/example.com/grace@v1", DiscoveredAt: now.AddDate(0, 0, -5)},
	}
	if err := c.InsertVulnerabilities(ctx, findings); err != nil {
		t.Fatal(err)
	}
	rows := []kev.Row{
		{Entry: kev.Entry{Source: kevSource1, CVEID: "CVE-2099-88901", DueDate: tomorrow}, FetchedAt: now},
		{Entry: kev.Entry{Source: kevSource2, CVEID: "CVE-2099-88901", DueDate: yesterday}, FetchedAt: now},
		{Entry: kev.Entry{Source: kevSource1, CVEID: "CVE-2099-88902", DueDate: late}, FetchedAt: now},
		{Entry: kev.Entry{Source: kevSource1, CVEID: "CVE-2099-88904", DueDate: tomorrow}, FetchedAt: now},
		{Entry: kev.Entry{Source: kevSource1, CVEID: "CVE-2099-88905", DueDate: yesterday}, FetchedAt: now},
	}
	if err := c.InsertKEVEntries(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertVEXStatements(ctx, []models.VEXStatement{{
		IngestedAt: now, VEXID: uuid.New(), DocumentID: project, SourceFile: source + ".openvex.json",
		SBOMID: sbomID.String(), Project: project, ProductPURL: findings[2].PURL,
		VulnID: findings[2].VulnID, Status: "not_affected", VEXTimestamp: now,
	}, {
		IngestedAt: now, VEXID: uuid.New(), DocumentID: project, SourceFile: source + ".openvex.json",
		SBOMID: sbomID.String(), Project: project, ProductPURL: findings[4].PURL,
		VulnID: findings[4].VulnID, Status: "under_investigation", VEXTimestamp: now,
	}}); err != nil {
		t.Fatal(err)
	}

	list, err := c.QueryVulnerabilities(ctx, 1, 20, "", VulnFilter{Projects: []string{project}})
	if err != nil {
		t.Fatal(err)
	}
	if list.Total != 5 {
		t.Fatalf("total = %d, want 5", list.Total)
	}
	for _, item := range list.Data {
		switch item.VulnID {
		case "GHSA-889-early":
			if item.SLAStatus != remediation.StatusOverdue || item.DueDateSource != "kev" || item.DueDate != yesterday.Format("2006-01-02") {
				t.Errorf("early KEV finding: %+v", item)
			}
		case "CVE-2099-88902":
			if item.SLAStatus != remediation.StatusOpen || item.DueDateSource != "sla" {
				t.Errorf("later KEV finding: %+v", item)
			}
		case "CVE-2099-88903":
			if item.SLAStatus != remediation.StatusNotAffected || item.DueDateSource != "" {
				t.Errorf("paused finding: %+v", item)
			}
		case "CVE-2099-88904":
			if item.SLAStatus != remediation.StatusOpen || item.DueDateSource != "kev" || item.DueDate != tomorrow.Format("2006-01-02") {
				t.Errorf("due soon KEV finding: %+v", item)
			}
		case "GHSA-889-grace":
			if item.SLAStatus != remediation.StatusOverdue || item.DueDateSource != "kev" || item.DueDate != yesterday.Format("2006-01-02") {
				t.Errorf("under investigation with normalized KEV alias: %+v", item)
			}
		default:
			t.Errorf("unexpected finding %s", item.VulnID)
		}
	}
	assertCounts := func(wantOverdue, wantDueSoon uint64) {
		t.Helper()
		filtered, err := c.QueryVulnerabilities(ctx, 1, 20, "", VulnFilter{Projects: []string{project}, Status: remediation.StatusOverdue})
		if err != nil {
			t.Fatal(err)
		}
		stats, err := c.QueryDashboardStats(ctx, VulnFilter{Projects: []string{project}})
		if err != nil {
			t.Fatal(err)
		}
		detail, err := c.QueryProjectDetail(ctx, project)
		if err != nil {
			t.Fatal(err)
		}
		if filtered.Total != wantOverdue || stats.OverdueCount != wantOverdue || detail.OverdueCount != wantOverdue {
			t.Errorf("overdue counts: list=%d dashboard=%d project=%d, want %d", filtered.Total, stats.OverdueCount, detail.OverdueCount, wantOverdue)
		}
		if stats.DueWithin7DCount != wantDueSoon || detail.DueWithin7DCount != wantDueSoon {
			t.Errorf("due soon counts: dashboard=%d project=%d, want %d", stats.DueWithin7DCount, detail.DueWithin7DCount, wantDueSoon)
		}
	}
	assertCounts(2, 1)
	if api := os.Getenv("BOMHORT_E2E_API"); api != "" {
		client := &http.Client{Timeout: 15 * time.Second}
		response, err := client.Get(api + "/api/v1/vulnerabilities?project=" + project + "&status=overdue")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var body dto.PaginatedResponse[dto.VulnerabilityListItem]
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK || body.Total != 2 || len(body.Data) != 2 || body.Data[0].DueDateSource != "kev" || body.Data[1].DueDateSource != "kev" {
			t.Errorf("HTTP overdue response: status=%d body=%+v", response.StatusCode, body)
		}
		var foundGrace bool
		for _, item := range body.Data {
			if item.VulnID == "GHSA-889-grace" {
				foundGrace = item.VEXStatus == "under_investigation" && item.DueDate == yesterday.Format("2006-01-02")
			}
		}
		if !foundGrace {
			t.Errorf("HTTP overdue response missing under-investigation KEV deadline: %+v", body.Data)
		}
		csvResponse, err := client.Get(api + "/api/v1/reports/vulnerabilities?format=csv&project=" + project + "&status=overdue")
		if err != nil {
			t.Fatal(err)
		}
		defer csvResponse.Body.Close()
		csvRows, err := csv.NewReader(csvResponse.Body).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if csvResponse.StatusCode != http.StatusOK || len(csvRows) != 3 || !strings.Contains(strings.Join(csvRows[0], ","), "due_date_source") || !strings.Contains(strings.Join(csvRows[1], ","), ",kev,") || !strings.Contains(strings.Join(csvRows[2], ","), ",kev,") {
			t.Errorf("HTTP CSV response: status=%d rows=%v", csvResponse.StatusCode, csvRows)
		}
	}
	stream, err := c.StreamVulnerabilities(ctx, "", VulnFilter{Projects: []string{project}, Status: remediation.StatusOverdue})
	if err != nil {
		t.Fatal(err)
	}
	var streamed []string
	for stream.Next() {
		streamed = append(streamed, stream.Item().VulnID)
	}
	if err := stream.Err(); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if len(streamed) != 2 || !(streamed[0] == "GHSA-889-early" || streamed[1] == "GHSA-889-early") || !(streamed[0] == "GHSA-889-grace" || streamed[1] == "GHSA-889-grace") {
		t.Errorf("filtered CSV stream findings = %v, want both early KEV findings", streamed)
	}
	off := remediation.DefaultPolicy()
	off.KEVOverridesSLA = false
	remediation.SetPolicy(off)
	assertCounts(0, 0)
}

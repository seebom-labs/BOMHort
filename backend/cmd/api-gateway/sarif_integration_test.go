package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	chgo "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func liveClickHouseClient(t *testing.T) *clickhouse.Client {
	t.Helper()
	host := os.Getenv("CLICKHOUSE_HOST")
	if host == "" {
		t.Skip("CLICKHOUSE_HOST not set - skipping live ClickHouse HTTP SARIF integration test")
	}
	port := os.Getenv("CLICKHOUSE_PORT")
	if port == "" {
		port = "9000"
	}
	db := os.Getenv("CLICKHOUSE_DATABASE")
	if db == "" {
		db = "bomhort"
	}
	user := os.Getenv("CLICKHOUSE_USER")
	if user == "" {
		user = "default"
	}
	conn, err := chgo.Open(&chgo.Options{
		Addr: []string{host + ":" + port},
		Auth: chgo.Auth{
			Database: db,
			Username: user,
			Password: os.Getenv("CLICKHOUSE_PASSWORD"),
		},
		DialTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("open ClickHouse: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := conn.Ping(ctx); err != nil {
		t.Fatalf("ping ClickHouse: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &clickhouse.Client{Conn: conn}
}

func TestSARIFLiveClickHouseEndpoints(t *testing.T) {
	ch := liveClickHouseClient(t)
	ctx := context.Background()

	project := "sarif-e2e-" + uuid.NewString()
	sbom1 := uuid.New()
	sbom2 := uuid.New()
	cleanSBOM := uuid.New()
	t.Cleanup(func() {
		for _, table := range []string{"sboms", "vulnerabilities", "vex_statements"} {
			_ = ch.Conn.Exec(context.Background(),
				"ALTER TABLE "+table+" DELETE WHERE sbom_id IN (?, ?, ?) SETTINGS mutations_sync = 1",
				sbom1, sbom2, cleanSBOM)
		}
	})

	t0 := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	t1 := t0.Add(15 * time.Minute)
	src1 := "pushed/" + uuid.NewString() + "-service.cdx.json"
	src2 := "pushed/" + uuid.NewString() + "-service.cdx.json"
	for _, s := range []struct {
		id  uuid.UUID
		at  time.Time
		src string
	}{
		{sbom1, t0, src1},
		{sbom2, t1, src2},
		{cleanSBOM, t1, "clean/empty.cdx.json"},
	} {
		if err := ch.InsertSBOM(ctx, &models.SBOM{
			IngestedAt:   s.at,
			SBOMID:       s.id,
			SourceFile:   s.src,
			SPDXVersion:  "CycloneDX-1.5",
			DocumentName: project,
			Project:      project,
			SHA256Hash:   uuid.NewString(),
			CreationDate: s.at,
		}); err != nil {
			t.Fatalf("InsertSBOM: %v", err)
		}
	}

	purl := "pkg:golang/example.com/e2e@v1.0.0"
	for _, id := range []uuid.UUID{sbom1, sbom2} {
		if err := ch.InsertVulnerabilities(ctx, []models.Vulnerability{{
			DiscoveredAt: t0,
			SBOMID:       id,
			SourceFile:   src1,
			Project:      project,
			VulnID:       "CVE-2026-60001",
			Severity:     "HIGH",
			CVSSScore:    8.2,
			PURL:         purl,
			Summary:      "live e2e finding",
			FixedVersion: "v1.0.2",
		}}); err != nil {
			t.Fatalf("InsertVulnerabilities: %v", err)
		}
	}
	if err := ch.InsertVEXStatements(ctx, []models.VEXStatement{{
		VEXID:         uuid.New(),
		SBOMID:        sbom1.String(),
		Project:       project,
		VulnID:        "CVE-2026-60001",
		ProductPURL:   purl,
		Status:        "not_affected",
		Justification: "vulnerable_code_not_in_execute_path",
		VEXTimestamp:  t1,
		IngestedAt:    t1,
	}}); err != nil {
		t.Fatalf("InsertVEXStatements: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/sboms/{id}/vulnerabilities", sbomVulnerabilitiesHandler(ch))
	mux.HandleFunc("GET /api/v1/projects/{name}/vulnerabilities", projectVulnerabilitiesHandler(ch))
	mux.HandleFunc("GET /api/v1/reports/vulnerabilities", vulnerabilityReportHandler(
		noParents,
		func(ctx context.Context, scope string, f clickhouse.VulnFilter) (vulnerabilityRows, error) {
			return ch.StreamVulnerabilities(ctx, scope, f)
		},
		time.Now,
	))

	// 1. Unknown SBOM returns 404; genuinely clean SBOM returns 200 empty SARIF.
	rec404 := httptest.NewRecorder()
	mux.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet,
		"/api/v1/sboms/"+uuid.NewString()+"/vulnerabilities?format=sarif", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("missing SBOM SARIF status=%d, want 404", rec404.Code)
	}
	recClean := httptest.NewRecorder()
	mux.ServeHTTP(recClean, httptest.NewRequest(http.MethodGet,
		"/api/v1/sboms/"+cleanSBOM.String()+"/vulnerabilities?format=sarif", nil))
	if recClean.Code != http.StatusOK {
		t.Fatalf("clean SBOM SARIF status=%d, want 200 (%s)", recClean.Code, recClean.Body.String())
	}

	// 2. Single SBOM SARIF strips pushed/<uuid>- and carries VEX justification.
	recSBOM := httptest.NewRecorder()
	mux.ServeHTTP(recSBOM, httptest.NewRequest(http.MethodGet,
		"/api/v1/sboms/"+sbom1.String()+"/vulnerabilities?format=sarif", nil))
	if recSBOM.Code != http.StatusOK {
		t.Fatalf("SBOM SARIF status=%d: %s", recSBOM.Code, recSBOM.Body.String())
	}
	sbomDoc := decodeSARIF(t, recSBOM.Body.Bytes())
	resSBOM := sbomDoc.Runs[0].Results[0]
	if len(resSBOM.Locations) != 1 || resSBOM.Locations[0].PhysicalLocation.ArtifactLocation.URI != "service.cdx.json" {
		t.Fatalf("SBOM SARIF location=%+v, want service.cdx.json", resSBOM.Locations)
	}
	if len(resSBOM.Suppressions) != 1 || resSBOM.Suppressions[0].Justification != "vulnerable_code_not_in_execute_path" {
		t.Fatalf("SBOM SARIF suppressions=%+v", resSBOM.Suppressions)
	}

	// 3. Project SARIF keeps partially suppressed finding unsuppressed across 2 SBOMs.
	recProj := httptest.NewRecorder()
	mux.ServeHTTP(recProj, httptest.NewRequest(http.MethodGet,
		"/api/v1/projects/"+project+"/vulnerabilities?format=sarif", nil))
	if recProj.Code != http.StatusOK {
		t.Fatalf("project SARIF status=%d: %s", recProj.Code, recProj.Body.String())
	}
	projDoc := decodeSARIF(t, recProj.Body.Bytes())
	if len(projDoc.Runs[0].Results[0].Suppressions) != 0 {
		t.Fatalf("partially suppressed project SARIF finding must NOT be suppressed: %+v", projDoc.Runs[0].Results[0].Suppressions)
	}

	// 4. Corpus SARIF stream carries VEX justification and real CVSS security-severity.
	recRep := httptest.NewRecorder()
	mux.ServeHTTP(recRep, httptest.NewRequest(http.MethodGet,
		"/api/v1/reports/vulnerabilities?format=sarif&project="+project, nil))
	if recRep.Code != http.StatusOK {
		t.Fatalf("report SARIF status=%d: %s", recRep.Code, recRep.Body.String())
	}
	repDoc := decodeSARIF(t, recRep.Body.Bytes())
	if len(repDoc.Runs[0].Results) != 2 {
		t.Fatalf("report SARIF results=%d, want 2", len(repDoc.Runs[0].Results))
	}
	if repDoc.Runs[0].Tool.Driver.Rules[0].Properties["security-severity"] != "8.2" {
		t.Fatalf("security-severity=%v, want 8.2", repDoc.Runs[0].Tool.Driver.Rules[0].Properties["security-severity"])
	}
}

package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func TestBlastRadiusHandlerValidation(t *testing.T) {
	stub := func(context.Context, string, string, clickhouse.VersionConstraint, uint64, uint64, bool) (*dto.BlastRadiusResponse, error) {
		t.Fatal("query must not be called on invalid input")
		return nil, nil
	}
	h := blastRadiusHandler(stub, time.Now)

	cases := []string{
		"/api/v1/blast-radius",
		"/api/v1/blast-radius?package=log4j&format=xml",
		"/api/v1/blast-radius?package=log4j&version=>1.0.0",
		"/api/v1/blast-radius?package=log4j&purl=not-a-purl",
		"/api/v1/blast-radius?package=log4j&version=%3C1.2.3.4",
		"/api/v1/blast-radius?package=Newtonsoft.Json&purl=pkg:nuget/Newtonsoft.Json&version=%3C1.2.3.4",
	}
	for _, target := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s = %d, want 400 (body: %s)", target, rec.Code, rec.Body.String())
		}
	}
}

func TestBlastRadiusHandlerJSONAndCSV(t *testing.T) {
	fixedNow := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	sample := &dto.BlastRadiusResponse{
		PackageName:           "golang.org/x/net",
		VersionConstraint:     "<0.23.0",
		TotalAffectedProjects: 1,
		TotalAffectedSBOMs:    1,
		SeverityDistribution:  dto.SeverityCounts{Total: 1, High: 1},
		ScopeDistribution:     map[string]uint64{"direct": 1},
		KnownVulnerabilities: []dto.BlastRadiusVulnerability{
			{ID: "CVE-2024-45338", Severity: "HIGH", FixedIn: "v0.33.0"},
			{ID: "CVE-2024-99999", Severity: "MEDIUM", FixedIn: "v0.25.0"},
		},
		Projects: []dto.BlastRadiusProject{
			{
				ProjectName:          "=FORMULA()",
				Version:              "v0.17.0",
				SBOMID:               "sbom-1",
				PURL:                 "pkg:golang/golang.org/x/net@v0.17.0",
				DependencyScope:      "direct",
				DependencyDepth:      1,
				KnownVulnerabilities: []string{"CVE-2024-45338"},
			},
			{
				ProjectName:     "clean-proj",
				Version:         "v0.22.0",
				SBOMID:          "sbom-2",
				PURL:            "pkg:golang/golang.org/x/net@v0.22.0",
				DependencyScope: "transitive",
				DependencyDepth: 2,
			},
		},
		Page:     1,
		PageSize: 50,
	}

	var gotAll bool
	stub := func(_ context.Context, pkg, _ string, c clickhouse.VersionConstraint, _, _ uint64, allRows bool) (*dto.BlastRadiusResponse, error) {
		gotAll = allRows
		if pkg != "golang.org/x/net" || c.Op != "<" || c.Version != "0.23.0" {
			t.Fatalf("unexpected args: pkg=%q constraint=%+v", pkg, c)
		}
		return sample, nil
	}
	h := blastRadiusHandler(stub, func() time.Time { return fixedNow })

	// JSON
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/blast-radius?package=golang.org/x/net&version=%3C0.23.0", nil))
	if rec.Code != http.StatusOK || gotAll {
		t.Fatalf("JSON status=%d allRows=%v, want 200/false", rec.Code, gotAll)
	}
	var out dto.BlastRadiusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.TotalAffectedProjects != 1 || out.KnownVulnerabilities[0].ID != "CVE-2024-45338" {
		t.Errorf("unexpected JSON payload: %+v", out)
	}

	// CSV
	recCSV := httptest.NewRecorder()
	h.ServeHTTP(recCSV, httptest.NewRequest(http.MethodGet, "/api/v1/blast-radius?package=golang.org/x/net&version=%3C0.23.0&format=csv", nil))
	if recCSV.Code != http.StatusOK || !gotAll {
		t.Fatalf("CSV status=%d allRows=%v, want 200/true", recCSV.Code, gotAll)
	}
	if ct := recCSV.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("Content-Type = %q", ct)
	}
	if cd := recCSV.Header().Get("Content-Disposition"); !strings.Contains(cd, "bomhort-blast-radius-2026-12-20.csv") {
		t.Errorf("Content-Disposition = %q", cd)
	}
	rows, err := csv.NewReader(strings.NewReader(recCSV.Body.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d CSV rows, want 3", len(rows))
	}
	if rows[1][0] != "'=FORMULA()" {
		t.Errorf("CSV formula cell not escaped: %q", rows[1][0])
	}
	if rows[1][4] != "direct" || rows[1][6] != "CVE-2024-45338" {
		t.Errorf("unexpected CSV row 1: %+v", rows[1])
	}
	if rows[2][0] != "clean-proj" || rows[2][6] != "" {
		t.Errorf("expected empty per-project CVEs for clean-proj, got: %+v", rows[2])
	}

	// Backend error -> 500
	errHandler := blastRadiusHandler(func(context.Context, string, string, clickhouse.VersionConstraint, uint64, uint64, bool) (*dto.BlastRadiusResponse, error) {
		return nil, errors.New("db down")
	}, time.Now)
	recErr := httptest.NewRecorder()
	errHandler.ServeHTTP(recErr, httptest.NewRequest(http.MethodGet, "/api/v1/blast-radius?package=log4j", nil))
	if recErr.Code != http.StatusInternalServerError {
		t.Errorf("error status = %d, want 500", recErr.Code)
	}
}

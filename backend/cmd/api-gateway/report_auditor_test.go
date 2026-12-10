package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func TestComplianceReportCSV(t *testing.T) {
	items := []dto.LicenseComplianceItem{
		{
			LicenseID:            "GPL-3.0-only",
			Category:             "copyleft",
			PackageCount:         4,
			SBOMCount:            2,
			NonCompliantPackages: []string{"=evil-pkg", "other-pkg"},
			ExemptedPackages:     []string{"exempt-pkg"},
			ExemptionReason:      "Approved exception",
		},
	}
	var gotFilter clickhouse.VulnFilter
	h := complianceReportHandler(
		newVulnFilter(nil),
		func(_ context.Context, f clickhouse.VulnFilter) ([]dto.LicenseComplianceItem, error) {
			gotFilter = f
			return items, nil
		},
		func() time.Time { return time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) },
	)

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/compliance?format=csv&project=payments", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if len(gotFilter.Projects) != 1 || gotFilter.Projects[0] != "payments" {
		t.Fatalf("projects = %v, want [payments]", gotFilter.Projects)
	}
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("invalid csv: %v", err)
	}
	if len(rows) != 2 || rows[1][0] != "GPL-3.0-only" || rows[1][4] != "'=evil-pkg;other-pkg" {
		t.Fatalf("rows = %+v", rows)
	}

	recBad := httptest.NewRecorder()
	h(recBad, httptest.NewRequest(http.MethodGet, "/api/v1/reports/compliance?format=pdf", nil))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("bad format status = %d, want 400", recBad.Code)
	}
}

func TestSBOMInventoryReportCSV(t *testing.T) {
	items := []dto.SBOMListItem{
		{
			SBOMID:          "11111111-1111-4111-8111-111111111111",
			Project:         "payments",
			DocumentName:    "payments-api",
			DocumentVersion: "1.2.3",
			SourceFile:      "payments.spdx.json",
			Origin:          "ci",
			Cluster:         "prod",
			Namespace:       "core",
			PackageCount:    42,
			VulnCount:       3,
			IngestedAt:      "2026-12-04T00:00:00Z",
		},
	}
	h := sbomInventoryReportHandler(
		newVulnFilter(nil),
		func(_ context.Context, _ clickhouse.VulnFilter) ([]dto.SBOMListItem, error) {
			return items, nil
		},
		func() time.Time { return time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) },
	)

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/sbom-inventory?format=csv", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("invalid csv: %v", err)
	}
	if len(rows) != 2 || rows[1][1] != "payments" || rows[1][8] != "42" || rows[1][9] != "3" {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestAuditBundleReportZIP(t *testing.T) {
	vulns := &fakeVulnRows{items: []dto.VulnerabilityListItem{
		{VulnID: "CVE-2024-3094", Severity: "CRITICAL", PURL: "pkg:generic/xz-utils@5.6.0"},
	}}
	comp := []dto.LicenseComplianceItem{{LicenseID: "MIT", Category: "permissive", PackageCount: 1, SBOMCount: 1}}
	inv := []dto.SBOMListItem{{SBOMID: "11111111-1111-4111-8111-111111111111", Project: "payments", PackageCount: 1}}

	h := auditBundleReportHandler(
		newVulnFilter(nil),
		func(_ context.Context, _ string, _ clickhouse.VulnFilter) (vulnerabilityRows, error) { return vulns, nil },
		func(_ context.Context, _ clickhouse.VulnFilter) ([]dto.LicenseComplianceItem, error) { return comp, nil },
		func(_ context.Context, _ clickhouse.VulnFilter) ([]dto.SBOMListItem, error) { return inv, nil },
		func(_ context.Context) (time.Time, error) { return time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC), nil },
		func() time.Time { return time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) },
	)

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/bundle?project=payments", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Fatalf("Content-Type = %q, want application/zip", ct)
	}

	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}

	entries := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		entries[f.Name] = data
	}

	var manifest auditBundleManifest
	if err := json.Unmarshal(entries["manifest.json"], &manifest); err != nil {
		t.Fatalf("decode manifest.json: %v", err)
	}
	if manifest.LastRefreshedAt != "2026-12-04T02:00:00Z" {
		t.Errorf("LastRefreshedAt = %q", manifest.LastRefreshedAt)
	}
	if len(manifest.Files) != 3 {
		t.Fatalf("manifest.Files = %+v, want 3 entries", manifest.Files)
	}
	for _, fd := range manifest.Files {
		sum := sha256.Sum256(entries[fd.Name])
		if got := hex.EncodeToString(sum[:]); got != fd.SHA256 {
			t.Errorf("%s sha256 = %s, want %s", fd.Name, got, fd.SHA256)
		}
	}
}

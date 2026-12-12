package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func TestParseKEV(t *testing.T) {
	cases := map[string][2]bool{
		"":      {false, true},
		"false": {false, true},
		"FALSE": {false, true},
		"true":  {true, true},
		"TRUE":  {true, true},
		"yes":   {false, false},
		"1":     {false, false},
	}
	for raw, want := range cases {
		got, ok := parseKEV(raw)
		if got != want[0] || ok != want[1] {
			t.Errorf("parseKEV(%q) = (%v, %v), want (%v, %v)", raw, got, ok, want[0], want[1])
		}
	}
}

type fakeKEVVulnLister struct {
	gotFilter clickhouse.VulnFilter
}

func (f *fakeKEVVulnLister) QueryVulnerabilities(_ context.Context, _, _ uint64, _ string, filter clickhouse.VulnFilter) (*dto.PaginatedResponse[dto.VulnerabilityListItem], error) {
	f.gotFilter = filter
	return &dto.PaginatedResponse[dto.VulnerabilityListItem]{Data: []dto.VulnerabilityListItem{}}, nil
}

func TestVulnListHandler_KEVParam(t *testing.T) {
	lister := &fakeKEVVulnLister{}
	h := vulnListHandler(lister, newVulnFilter(nil), nil)

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?kev=true", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !lister.gotFilter.KEVOnly {
		t.Error("expected KEVOnly=true to be passed to QueryVulnerabilities")
	}

	rec = httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?kev=invalid", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status for invalid kev = %d, want 400", rec.Code)
	}
}

type fakeKEVStatusQuerier struct {
	gotEnabled bool
	resp       *dto.KEVStatusResponse
	err        error
}

func (f *fakeKEVStatusQuerier) QueryKEVStatus(_ context.Context, enabled bool) (*dto.KEVStatusResponse, error) {
	f.gotEnabled = enabled
	return f.resp, f.err
}

func TestKEVStatusHandler(t *testing.T) {
	q := &fakeKEVStatusQuerier{
		resp: &dto.KEVStatusResponse{
			Enabled: true,
			State:   "ok",
			Sources: []dto.KEVSourceStatus{{
				Source:         "cisa",
				State:          "ok",
				CatalogVersion: "2026.12.01",
				DateReleased:   "2026-12-01T12:00:00Z",
				EntryCount:     1200,
				LastAttemptAt:  "2026-12-02T02:00:00Z",
				LastSuccessAt:  "2026-12-02T02:00:00Z",
				LastResult:     "unchanged",
			}},
		},
	}

	rec := httptest.NewRecorder()
	kevStatusHandler(true, q).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/kev/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !q.gotEnabled {
		t.Error("expected enabled=true to be forwarded")
	}
	var decoded dto.KEVStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if decoded.State != "ok" || len(decoded.Sources) != 1 || decoded.Sources[0].CatalogVersion != "2026.12.01" {
		t.Errorf("decoded = %+v, want state=ok cisa v2026.12.01", decoded)
	}

	errQ := &fakeKEVStatusQuerier{err: errors.New("clickhouse unreachable")}
	rec = httptest.NewRecorder()
	kevStatusHandler(false, errQ).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/kev/status", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("error status = %d, want 500", rec.Code)
	}
	if errQ.gotEnabled {
		t.Error("expected enabled=false to be forwarded")
	}
}

func TestVulnerabilityCSVRecord_KEVColumns(t *testing.T) {
	wantCols := []string{"kev_listed", "kev_date_added", "kev_due_date", "kev_ransomware", "kev_sources"}
	if len(vulnerabilityCSVHeader) < len(wantCols) {
		t.Fatalf("header too short: %v", vulnerabilityCSVHeader)
	}
	tail := vulnerabilityCSVHeader[len(vulnerabilityCSVHeader)-len(wantCols):]
	for i, want := range wantCols {
		if tail[i] != want {
			t.Errorf("header[%d] = %q, want %q", len(vulnerabilityCSVHeader)-len(wantCols)+i, tail[i], want)
		}
	}

	kevItem := dto.VulnerabilityListItem{
		CVEID:         "CVE-2021-44228",
		VulnID:        "GHSA-jfh8-c2jp-5v3q",
		Severity:      "CRITICAL",
		KEVListed:     true,
		KEVDateAdded:  "2021-12-10",
		KEVDueDate:    "2021-12-24",
		KEVRansomware: true,
		KEVSources:    []string{"cisa"},
	}
	rec := vulnerabilityCSVRecord(kevItem)
	if len(rec) != len(vulnerabilityCSVHeader) {
		t.Fatalf("record length = %d, header length = %d", len(rec), len(vulnerabilityCSVHeader))
	}
	gotTail := rec[len(rec)-len(wantCols):]
	wantVals := []string{"true", "2021-12-10", "2021-12-24", "true", "cisa"}
	for i, want := range wantVals {
		if gotTail[i] != want {
			t.Errorf("KEV CSV %s = %q, want %q", wantCols[i], gotTail[i], want)
		}
	}

	kevNoRansomware := dto.VulnerabilityListItem{
		CVEID:         "CVE-2024-3094",
		VulnID:        "CVE-2024-3094",
		Severity:      "CRITICAL",
		KEVListed:     true,
		KEVDateAdded:  "2024-04-01",
		KEVDueDate:    "2024-04-22",
		KEVRansomware: false,
		KEVSources:    []string{"cisa"},
	}
	noRansomRec := vulnerabilityCSVRecord(kevNoRansomware)
	noRansomTail := noRansomRec[len(noRansomRec)-len(wantCols):]
	wantNoRansomVals := []string{"true", "2024-04-01", "2024-04-22", "false", "cisa"}
	for i, want := range wantNoRansomVals {
		if noRansomTail[i] != want {
			t.Errorf("KEV non-ransomware CSV %s = %q, want %q", wantCols[i], noRansomTail[i], want)
		}
	}

	nonKEV := vulnerabilityCSVRecord(dto.VulnerabilityListItem{VulnID: "CVE-2024-0001"})
	nonTail := nonKEV[len(nonKEV)-len(wantCols):]
	wantNonVals := []string{"false", "", "", "false", ""}
	for i, want := range wantNonVals {
		if nonTail[i] != want {
			t.Errorf("non-KEV CSV %s = %q, want %q", wantCols[i], nonTail[i], want)
		}
	}
}

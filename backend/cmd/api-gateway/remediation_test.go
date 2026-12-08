package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/projectgroup"
	"github.com/seebom-labs/bomhort/backend/internal/remediation"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func intPtrCSV(v int) *int { return &v }

type stubStatusVulnLister struct {
	gotFilter clickhouse.VulnFilter
}

func (s *stubStatusVulnLister) QueryVulnerabilities(_ context.Context, page, pageSize uint64, _ string, f clickhouse.VulnFilter) (*dto.PaginatedResponse[dto.VulnerabilityListItem], error) {
	s.gotFilter = f
	return &dto.PaginatedResponse[dto.VulnerabilityListItem]{
		Data:     []dto.VulnerabilityListItem{},
		Total:    0,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

func TestVulnListHandler_StatusFilter(t *testing.T) {
	noParents := func(context.Context) (map[string]projectgroup.Assignment, error) { return nil, nil }
	filter := newVulnFilter(noParents)

	for _, status := range []string{"overdue", "open", "in_progress", "fixed", "not_affected"} {
		t.Run("valid_"+status, func(t *testing.T) {
			stub := &stubStatusVulnLister{}
			h := vulnListHandler(stub, filter, nil)
			req := httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?status="+status, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
			}
			if stub.gotFilter.Status != status {
				t.Errorf("filter.Status = %q, want %q", stub.gotFilter.Status, status)
			}
		})
	}

	t.Run("invalid_status", func(t *testing.T) {
		stub := &stubStatusVulnLister{}
		h := vulnListHandler(stub, filter, nil)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?status=bogus", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})
}

func TestVulnerabilityReportHandler_StatusFilter(t *testing.T) {
	noParents := func(context.Context) (map[string]projectgroup.Assignment, error) { return nil, nil }
	filter := newVulnFilter(noParents)

	var got clickhouse.VulnFilter
	h := vulnerabilityReportHandler(filter, func(_ context.Context, _ string, f clickhouse.VulnFilter) (vulnerabilityRows, error) {
		got = f
		return &fakeVulnRows{}, nil
	}, func() time.Time { return time.Date(2026, 10, 14, 0, 0, 0, 0, time.UTC) })

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/vulnerabilities?format=csv&status=overdue", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if got.Status != "overdue" {
		t.Errorf("report filter.Status = %q, want overdue", got.Status)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/vulnerabilities?format=csv&status=bogus", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid status = %d, want 400", rec.Code)
	}
}

func TestRemediationPolicyHandlerAndInit(t *testing.T) {
	orig := remediation.GetPolicy()
	t.Cleanup(func() { remediation.SetPolicy(orig) })

	// 1. Missing file falls back to default policy.
	p, fromFile, err := initRemediationPolicy(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatalf("missing file returned error: %v", err)
	}
	if fromFile || p.SLADays.Critical != 14 {
		t.Errorf("missing file = (fromFile=%v, critical=%d), want (false, 14)", fromFile, p.SLADays.Critical)
	}

	// 2. Valid file loads and is served by GET /api/v1/remediation-policy.
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, []byte(`{"sla_days":{"critical":7,"high":14,"medium":60,"low":120}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, fromFile, err = initRemediationPolicy(validPath)
	if err != nil {
		t.Fatalf("valid file returned error: %v", err)
	}
	if !fromFile || p.SLADays.Critical != 7 || p.UnderInvestigationGraceDays != 7 {
		t.Errorf("valid file = %+v (fromFile=%v), want critical=7 grace=7", p, fromFile)
	}

	rec := httptest.NewRecorder()
	remediationPolicyHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/remediation-policy", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("policy endpoint status = %d, want 200", rec.Code)
	}
	var decoded remediation.Policy
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if decoded.SLADays.Critical != 7 || decoded.SLADays.Low != 120 {
		t.Errorf("policy endpoint returned %+v, want critical=7 low=120", decoded)
	}

	// 3. Existing file with invalid clock_starts_at or unknown key must return an error.
	for name, body := range map[string]string{
		"bad_clock":   `{"sla_days":{"critical":7,"high":14,"medium":60,"low":120},"clock_starts_at":"published_at"}`,
		"unknown_key": `{"sla_days":{"critical":7,"high":14,"medium":60,"low":120},"under_investigation_grace_day":5}`,
		"bad_json":    `{not-json`,
	} {
		t.Run(name, func(t *testing.T) {
			badPath := filepath.Join(dir, name+".json")
			if err := os.WriteFile(badPath, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := initRemediationPolicy(badPath); err == nil {
				t.Errorf("initRemediationPolicy(%s) succeeded, want error", name)
			}
		})
	}
}

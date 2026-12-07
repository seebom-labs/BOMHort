package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/projectgroup"
	"github.com/seebom-labs/bomhort/backend/internal/remediation"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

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

func TestRemediationPolicyEndpointShape(t *testing.T) {
	p := remediation.DefaultPolicy()
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusOK, p)

	var decoded remediation.Policy
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if decoded.SLADays.Critical != 14 || decoded.SLADays.High != 30 {
		t.Errorf("unexpected decoded policy: %+v", decoded)
	}
}

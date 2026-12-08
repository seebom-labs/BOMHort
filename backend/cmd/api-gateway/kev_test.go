package main

import (
	"context"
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

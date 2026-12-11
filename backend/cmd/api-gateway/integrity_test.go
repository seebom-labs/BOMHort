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

type fakeIntegrityQuerier struct {
	filter   clickhouse.IntegrityFilter
	page     uint64
	pageSize uint64
	err      error
}

func (f *fakeIntegrityQuerier) QueryPackageIntegrity(_ context.Context, filter clickhouse.IntegrityFilter, page, pageSize uint64) (*dto.PaginatedResponse[dto.PackageIntegrityItem], error) {
	f.filter, f.page, f.pageSize = filter, page, pageSize
	if f.err != nil {
		return nil, f.err
	}
	return &dto.PaginatedResponse[dto.PackageIntegrityItem]{
		Data: []dto.PackageIntegrityItem{{PackageName: "bad", Integrity: "mismatch"}}, Total: 1, Page: page, PageSize: pageSize,
	}, nil
}

func (f *fakeIntegrityQuerier) QueryPackageIntegritySummary(_ context.Context, filter clickhouse.IntegrityFilter) (map[string]uint64, error) {
	f.filter = filter
	if f.err != nil {
		return nil, f.err
	}
	return map[string]uint64{"verified": 3, "mismatch": 1, "unverifiable": 0, "unchecked": 2}, nil
}

func serveIntegrity(q integrityQuerier, target string) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	registerIntegrityRoutes(mux, q)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestPackageIntegrityList(t *testing.T) {
	q := &fakeIntegrityQuerier{}
	rec := serveIntegrity(q, "/api/v1/packages/integrity?integrity=mismatch&project=shop&cluster=c1&namespace=ns&page=2&page_size=10")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	want := clickhouse.IntegrityFilter{Status: "mismatch", Project: "shop", Cluster: "c1", Namespace: "ns"}
	if q.filter != want || q.page != 2 || q.pageSize != 10 {
		t.Errorf("query got filter %+v page %d size %d", q.filter, q.page, q.pageSize)
	}
	var body dto.PaginatedResponse[dto.PackageIntegrityItem]
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Total != 1 || body.Data[0].Integrity != "mismatch" {
		t.Errorf("body = %s (%v)", rec.Body, err)
	}
}

func TestPackageIntegrityRejectsBadInput(t *testing.T) {
	for _, target := range []string{
		"/api/v1/packages/integrity?integrity=bogus",
		"/api/v1/packages/integrity?sbom_id=not-a-uuid",
		"/api/v1/packages/integrity/summary?sbom_id=not-a-uuid",
	} {
		t.Run(target, func(t *testing.T) {
			if rec := serveIntegrity(&fakeIntegrityQuerier{}, target); rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", rec.Code)
			}
		})
	}
}

func TestPackageIntegrityAcceptsEveryStatus(t *testing.T) {
	for _, status := range []string{"verified", "mismatch", "unverifiable", "unchecked"} {
		if rec := serveIntegrity(&fakeIntegrityQuerier{}, "/api/v1/packages/integrity?integrity="+status); rec.Code != http.StatusOK {
			t.Errorf("integrity=%s: status = %d, want 200", status, rec.Code)
		}
	}
}

func TestPackageIntegritySummary(t *testing.T) {
	q := &fakeIntegrityQuerier{}
	rec := serveIntegrity(q, "/api/v1/packages/integrity/summary?sbom_id=0b5e3c4e-7d7b-4b8e-9f1a-2c3d4e5f6a7b")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if q.filter.SBOMID != "0b5e3c4e-7d7b-4b8e-9f1a-2c3d4e5f6a7b" {
		t.Errorf("filter = %+v", q.filter)
	}
	var counts map[string]uint64
	if err := json.Unmarshal(rec.Body.Bytes(), &counts); err != nil || counts["mismatch"] != 1 || counts["verified"] != 3 {
		t.Errorf("body = %s (%v)", rec.Body, err)
	}
}

func TestPackageIntegrityDatabaseErrorIs500(t *testing.T) {
	for _, target := range []string{"/api/v1/packages/integrity", "/api/v1/packages/integrity/summary"} {
		if rec := serveIntegrity(&fakeIntegrityQuerier{err: errors.New("boom")}, target); rec.Code != http.StatusInternalServerError {
			t.Errorf("%s: status = %d, want 500", target, rec.Code)
		}
	}
}

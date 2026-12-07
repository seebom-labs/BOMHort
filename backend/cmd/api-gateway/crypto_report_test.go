package main

import (
	"context"
	"encoding/csv"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
)

type fakeCryptoRows struct {
	items []clickhouse.CryptoInventoryItem
	index int
}

func (r *fakeCryptoRows) Next() bool                           { r.index++; return r.index <= len(r.items) }
func (r *fakeCryptoRows) Item() clickhouse.CryptoInventoryItem { return r.items[r.index-1] }
func (r *fakeCryptoRows) Err() error                           { return nil }
func (r *fakeCryptoRows) Close() error                         { return nil }

func TestCryptoReport(t *testing.T) {
	stream := func(_ context.Context, filters clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error) {
		if filters.Project != "example" || filters.Class != "pqc" || !filters.Historical || filters.Cluster != "prod" || filters.Namespace != "ns" || filters.Tag != "cncf" {
			t.Errorf("filters: %+v", filters)
		}
		return &fakeCryptoRows{items: []clickhouse.CryptoInventoryItem{{
			Project: filters.Project,
			CryptoAsset: clickhouse.CryptoAsset{
				Asset:        cbom.Asset{Name: "=formula", Properties: cbom.CryptoProperties{AssetType: "algorithm"}},
				QuantumClass: cbom.PostQuantum,
			},
		}}}, nil
	}
	rec := httptest.NewRecorder()
	cryptoReportHandler(stream).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/crypto-inventory?project=example&class=pqc&historical=true&cluster=prod&namespace=ns&tag=cncf", nil))
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil || rec.Code != http.StatusOK || len(rows) != 2 || rows[1][7] != "'=formula" || rows[1][9] != "pqc" {
		t.Fatalf("status %d rows %+v error %v", rec.Code, rows, err)
	}
	rec = httptest.NewRecorder()
	cryptoReportHandler(stream).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/crypto-inventory?class=invalid", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("invalid filter status = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	cryptoReportHandler(func(context.Context, clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error) {
		return nil, errors.New("db down")
	}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/crypto-inventory", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("database error status = %d", rec.Code)
	}
}

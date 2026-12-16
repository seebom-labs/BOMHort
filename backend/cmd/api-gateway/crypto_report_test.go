package main

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
)

type fakeCryptoRows struct {
	items []clickhouse.CryptoInventoryItem
	index int
	err   error
}

func (r *fakeCryptoRows) Next() bool                           { r.index++; return r.index <= len(r.items) }
func (r *fakeCryptoRows) Item() clickhouse.CryptoInventoryItem { return r.items[r.index-1] }
func (r *fakeCryptoRows) Err() error                           { return r.err }
func (r *fakeCryptoRows) Close() error                         { return nil }

func TestCryptoReport(t *testing.T) {
	stream := func(_ context.Context, filters clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error) {
		if filters.Project != "example" || filters.Class != "pqc" || !filters.Historical || filters.Cluster != "prod" || filters.Namespace != "ns" || filters.Tag != "cncf" ||
			filters.Primitive != "signature" || filters.ParameterSet != "768" || filters.ProtocolVersion != "1.3" || filters.CertIssuer != "example" || filters.SuiteClass != "pqc" || filters.Sort != "references" {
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
	cryptoReportHandler(stream).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/crypto-inventory?project=example&class=pqc&historical=true&cluster=prod&namespace=ns&tag=cncf&primitive=signature&parameter_set=768&protocol_version=1.3&cert_issuer=example&suite_class=pqc&sort=references", nil))
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil || rec.Code != http.StatusOK || len(rows) != 2 || rows[1][7] != "'=formula" || rows[1][9] != "pqc" ||
		rows[0][11] != "used_by_truncated" || rows[1][11] != "false" {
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

func TestCryptoReportsAbortTruncatedResponses(t *testing.T) {
	rules, err := watchCryptoPolicy(context.Background(), rulesource.Options{Paths: []string{filepath.Join(t.TempDir(), "missing.json")}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	stream := func(context.Context, clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error) {
		items := make([]clickhouse.CryptoInventoryItem, csvFlushEvery*2)
		for i := range items {
			items[i].Project = strings.Repeat("project", 10)
			items[i].Asset = cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm"}}
		}
		return &fakeCryptoRows{items: items, err: errors.New("connection lost")}, nil
	}
	for name, handler := range map[string]http.HandlerFunc{
		"inventory": cryptoReportHandler(stream),
		"migration": cryptoMigrationReportHandler(stream),
		"policy":    cryptoPolicyReportHandler(stream, rules),
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(handler)
			defer server.Close()
			resp, err := server.Client().Get(server.URL)
			if err != nil {
				t.Fatalf("no response before simulated failure: %v", err)
			}
			defer resp.Body.Close()
			data, err := io.ReadAll(resp.Body)
			if err == nil || len(data) == 0 {
				t.Fatalf("partial response was not reported as an error: bytes=%d error=%v", len(data), err)
			}
		})
	}
}

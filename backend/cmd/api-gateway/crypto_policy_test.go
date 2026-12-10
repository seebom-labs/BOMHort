package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
)

func TestParseCryptoPolicyRefreshInterval(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  time.Duration
		valid bool
	}{
		{"60s", time.Minute, true},
		{"0s", 0, true},
		{"0", 0, false},
		{"-1s", 0, false},
		{"invalid", 0, false},
	} {
		got, err := parseCryptoPolicyRefreshInterval(tc.value)
		if tc.valid && (err != nil || got != tc.want) {
			t.Errorf("%q: got %s, err %v; want %s", tc.value, got, err, tc.want)
		}
		if !tc.valid && err == nil {
			t.Errorf("%q accepted: %s", tc.value, got)
		}
	}
}

type policyInventoryReader struct {
	item clickhouse.CryptoInventoryItem
}

func (f policyInventoryReader) QueryCryptoInventoryFiltered(_ context.Context, _ clickhouse.CryptoInventoryFilters, page, size uint64) (*clickhouse.CryptoInventory, error) {
	return &clickhouse.CryptoInventory{Data: []clickhouse.CryptoInventoryItem{f.item}, Total: 1, Page: page, PageSize: size}, nil
}

func TestCryptoPolicyHandlerAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	rules, err := watchCryptoPolicy(context.Background(), rulesource.Options{Paths: []string{path}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	item := clickhouse.CryptoInventoryItem{Project: "project", CryptoAsset: clickhouse.CryptoAsset{
		Asset: cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm"}},
	}}
	handler := cryptoPolicyHandler(policyInventoryReader{item}, rules)
	check := func(status int, present bool, finding string) {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/policy", nil))
		if rec.Code != status {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		if status == http.StatusOK {
			var body cryptoPolicyResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.PolicyPresent != present || len(body.Data) != 1 || body.Data[0].Findings[0].Status != finding {
				t.Fatalf("response: %+v", body)
			}
		}
	}
	check(http.StatusOK, false, "unknown")
	if err := os.WriteFile(path, []byte(`{"rules":[{"id":"rsa","asset_type":"algorithm","name":"RSA","action":"deny"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := rules.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	check(http.StatusOK, true, "violation")
	if err := os.WriteFile(path, []byte(`{"rules":[{"id":"rsa","asset_type":"algorithm","name":"RSA","action":"allow"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := rules.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	check(http.StatusOK, true, "allowed")
	if err := os.WriteFile(path, []byte(`{"rules":[],"invalid":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := rules.Refresh(context.Background()); err == nil {
		t.Fatal("invalid update accepted")
	}
	check(http.StatusInternalServerError, false, "")
}

func TestCryptoPolicyReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"rules":[{"id":"rsa","asset_type":"algorithm","name":"RSA","action":"deprecated","sunset":"2000-01-01T00:00:00Z"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	rules, err := watchCryptoPolicy(context.Background(), rulesource.Options{Paths: []string{path}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	stream := func(_ context.Context, filters clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error) {
		if filters.SuiteClass != "hybrid" || filters.Primitive != "sign" {
			t.Errorf("filters: %+v", filters)
		}
		return &fakeCryptoRows{items: []clickhouse.CryptoInventoryItem{{
			Project: "=project", CryptoAsset: clickhouse.CryptoAsset{Asset: cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm"}}},
		}}}, nil
	}
	rec := httptest.NewRecorder()
	cryptoPolicyReportHandler(stream, rules).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/crypto-policy?suite_class=hybrid&primitive=sign", nil))
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil || rec.Code != http.StatusOK || len(rows) != 2 || rows[1][0] != "'=project" || rows[1][10] != "violation" || rows[0][12] != "sunset" || rows[1][12] != "2000-01-01T00:00:00Z" {
		t.Fatalf("status %d rows %+v error %v", rec.Code, rows, err)
	}
}

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	json "github.com/goccy/go-json"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
)

func TestCryptoDocumentEvidenceResponse(t *testing.T) {
	reader := &fakeCryptoReader{result: &clickhouse.CryptoDocument{
		Inspected: true, Data: []clickhouse.CryptoAsset{},
		Evidence: cbom.Evidence{
			Source:    &cbom.EvidenceSource{Timestamp: "source-time", Tools: []string{"scanner"}, Description: "source claim"},
			Endpoints: []cbom.Endpoint{{Ref: "service", DefaultProbe: cbom.TLSProbe{Group: "X25519"}, TLS12AcceptedGroups: []string{"P-256"}}},
		},
	}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/sboms/{id}/crypto", cryptoDocumentHandler(reader))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+patchTestID+"/crypto?page=2", nil))
	var response clickhouse.CryptoDocument
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &response) != nil ||
		response.Source == nil || response.Source.Timestamp != "source-time" || len(response.Endpoints) != 1 ||
		response.Endpoints[0].DefaultProbe.Group != "X25519" || len(response.Endpoints[0].TLS12AcceptedGroups) != 1 {
		t.Fatalf("status %d response %s", rec.Code, rec.Body.String())
	}
}

func TestCryptoDocumentHistoricalIKEIsSanitized(t *testing.T) {
	stored := `{"name":"IKE","properties":{"assetType":"protocol","protocolProperties":{"ikev2TransformTypes":{"encr":[{"name":"AES","keyLength":256,"algorithm":"alg","privateKey":"secret"}],"ke":["alg",{"group":31,"algorithm":"alg","value":"secret"}]}}}}`
	var asset cbom.Asset
	if err := json.Unmarshal([]byte(stored), &asset); err != nil {
		t.Fatal(err)
	}
	reader := &fakeCryptoReader{result: &clickhouse.CryptoDocument{Inspected: true, Data: []clickhouse.CryptoAsset{{Asset: asset}}}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/sboms/{id}/crypto", cryptoDocumentHandler(reader))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+patchTestID+"/crypto", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Contains(body, "secret") || strings.Contains(body, "privateKey") ||
		!strings.Contains(body, `"keyLength":256`) || !strings.Contains(body, `"group":31`) || !strings.Contains(body, `"ke":["alg"`) {
		t.Fatalf("historical asset response: %s", body)
	}
}

func TestCryptoDocumentCertificateEvidenceResponse(t *testing.T) {
	var asset cbom.Asset
	stored := `{"name":"cert","properties":{"assetType":"certificate"},"certificate_evidence":{"serial_number":"A123","sha256_fingerprint":"` + strings.Repeat("AB:", 31) + `AB","schema_serial_number":"B456","schema_fingerprint":{"alg":"SHA-256","content":"` + strings.Repeat("ab", 32) + `","secret":"must-not-leak"},"secret":"must-not-leak"}}`
	if err := json.Unmarshal([]byte(stored), &asset); err != nil {
		t.Fatal(err)
	}
	reader := &fakeCryptoReader{result: &clickhouse.CryptoDocument{Inspected: true, Data: []clickhouse.CryptoAsset{{Asset: asset}}}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/sboms/{id}/crypto", cryptoDocumentHandler(reader))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+patchTestID+"/crypto", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Contains(body, "must-not-leak") ||
		!strings.Contains(body, `"serial_number":"A123"`) || !strings.Contains(body, `"sha256_fingerprint":`) ||
		!strings.Contains(body, `"schema_serial_number":"B456"`) || !strings.Contains(body, `"schema_fingerprint":{"alg":"SHA-256"`) {
		t.Fatalf("certificate response: %s", body)
	}
}

type fakeCryptoReader struct {
	result *clickhouse.CryptoDocument
	err    error
	page   uint64
	size   uint64
}

func (f *fakeCryptoReader) QueryCryptoDocument(_ context.Context, _ string, page, size uint64) (*clickhouse.CryptoDocument, error) {
	f.page, f.size = page, size
	return f.result, f.err
}

func TestCryptoDocumentHandler(t *testing.T) {
	tests := []struct {
		name, path string
		reader     fakeCryptoReader
		status     int
	}{
		{"invalid UUID", "/api/v1/sboms/bad/crypto", fakeCryptoReader{}, http.StatusBadRequest},
		{"unknown SBOM", "/api/v1/sboms/" + patchTestID + "/crypto", fakeCryptoReader{err: clickhouse.ErrSBOMNotFound}, http.StatusNotFound},
		{"database error", "/api/v1/sboms/" + patchTestID + "/crypto", fakeCryptoReader{err: errors.New("db down")}, http.StatusInternalServerError},
		{"uninspected", "/api/v1/sboms/" + patchTestID + "/crypto?page=2&page_size=1000", fakeCryptoReader{result: &clickhouse.CryptoDocument{Inspected: false, Data: []clickhouse.CryptoAsset{}}}, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("GET /api/v1/sboms/{id}/crypto", cryptoDocumentHandler(&tt.reader))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.status, rec.Body.String())
			}
			if tt.name == "uninspected" {
				if tt.reader.page != 2 || tt.reader.size != 500 {
					t.Errorf("pagination = %d/%d, want 2/500", tt.reader.page, tt.reader.size)
				}
				var response clickhouse.CryptoDocument
				if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Inspected || response.Data == nil {
					t.Errorf("response = %+v, error %v", response, err)
				}
			}
		})
	}
}

type fakeCryptoProjectReader struct {
	version string
}

func (f *fakeCryptoProjectReader) QueryProjectCrypto(_ context.Context, name, version string, page, size uint64) (*clickhouse.CryptoProject, error) {
	f.version = version
	if name == "missing" {
		return nil, clickhouse.ErrSBOMNotFound
	}
	return &clickhouse.CryptoProject{Project: name, Version: version, Data: []clickhouse.CryptoProjectDocument{}, Page: page, PageSize: size}, nil
}

func TestCryptoProjectHandler(t *testing.T) {
	reader := &fakeCryptoProjectReader{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/projects/{name}/crypto", cryptoProjectHandler(reader))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/projects/example/crypto?version=1.2", nil))
	if rec.Code != http.StatusOK || reader.version != "1.2" {
		t.Fatalf("status %d version %q", rec.Code, reader.version)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/projects/missing/crypto", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing status %d", rec.Code)
	}
}

type fakeCryptoHistoryReader struct {
	project    string
	page, size uint64
	err        error
}

func (f *fakeCryptoHistoryReader) QueryCryptoHistory(_ context.Context, project string, page, size uint64) (*clickhouse.CryptoHistory, error) {
	f.project, f.page, f.size = project, page, size
	return &clickhouse.CryptoHistory{Data: []clickhouse.CryptoHistoryRow{}}, f.err
}

func TestCryptoHistoryHandler(t *testing.T) {
	reader := &fakeCryptoHistoryReader{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/projects/{name}/crypto/history", cryptoHistoryHandler(reader))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/projects/org%2Fexample/crypto/history?page=2&page_size=1000", nil))
	if rec.Code != http.StatusOK || reader.project != "org/example" || reader.page != 2 || reader.size != 500 {
		t.Fatalf("status %d reader %+v", rec.Code, reader)
	}
	reader.err = errors.New("db down")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/projects/example/crypto/history", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("database error: %d", rec.Code)
	}
}

type fakeCryptoInventoryReader struct {
	project, class, search  string
	cluster, namespace, tag string
	filters                 clickhouse.CryptoInventoryFilters
	historical              bool
	page, size              uint64
	err                     error
}

func (f *fakeCryptoInventoryReader) QueryCryptoInventoryFiltered(_ context.Context, filters clickhouse.CryptoInventoryFilters, page, size uint64) (*clickhouse.CryptoInventory, error) {
	f.project, f.class, f.historical, f.page, f.size = filters.Project, filters.Class, filters.Historical, page, size
	f.cluster, f.namespace, f.tag = filters.Cluster, filters.Namespace, filters.Tag
	f.search = filters.Search
	f.filters = filters
	return &clickhouse.CryptoInventory{Data: []clickhouse.CryptoInventoryItem{}}, f.err
}

func TestCryptoInventoryHandler(t *testing.T) {
	reader := &fakeCryptoInventoryReader{}
	handler := cryptoInventoryHandler(reader)
	tests := []struct {
		query  string
		status int
	}{
		{"?project=example&class=pqc&historical=true&page=2&page_size=1000&cluster=prod&namespace=ns&tag=cncf&q=+ML-KEM+&primitive=pke&parameter_set=768&protocol_version=1.3&cert_issuer=example&suite_class=hybrid&sort=references", http.StatusOK},
		{"?class=guessed", http.StatusBadRequest},
		{"?historical=1", http.StatusBadRequest},
		{"?q=" + strings.Repeat("x", 201), http.StatusBadRequest},
		{"?cert_issuer=" + strings.Repeat("x", 201), http.StatusBadRequest},
		{"?sort=invalid", http.StatusBadRequest},
		{"?suite_class=invalid", http.StatusBadRequest},
	}

	for _, tt := range tests {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/inventory"+tt.query, nil))
		if rec.Code != tt.status {
			t.Errorf("%s: status = %d, want %d", tt.query, rec.Code, tt.status)
		}
	}
	if reader.project != "example" || reader.class != "pqc" || reader.search != "ML-KEM" || !reader.historical || reader.page != 2 || reader.size != 500 || reader.cluster != "prod" || reader.namespace != "ns" || reader.tag != "cncf" {
		t.Errorf("parameters = %+v", reader)
	}
	if reader.filters.Primitive != "pke" || reader.filters.ParameterSet != "768" || reader.filters.ProtocolVersion != "1.3" || reader.filters.CertIssuer != "example" || reader.filters.SuiteClass != "hybrid" || reader.filters.Sort != "references" {
		t.Errorf("asset filters = %+v", reader.filters)
	}
	reader.err = errors.New("db down")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/inventory", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("database error: status = %d", rec.Code)
	}
}

type fakeCryptoCoverageReader struct {
	historical bool
	filters    clickhouse.CryptoInventoryFilters
	err        error
}

func (f *fakeCryptoCoverageReader) QueryCryptoCoverageFiltered(_ context.Context, filters clickhouse.CryptoInventoryFilters) (*clickhouse.CryptoCoverage, error) {
	f.historical, f.filters = filters.Historical, filters
	return &clickhouse.CryptoCoverage{Documents: 2, Uninspected: 1}, f.err
}

func TestCryptoCoverageHandler(t *testing.T) {
	reader := &fakeCryptoCoverageReader{}
	handler := cryptoCoverageHandler(reader)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/coverage?historical=true&project=p&cluster=c&namespace=n&tag=t", nil))
	if rec.Code != http.StatusOK || !reader.historical || reader.filters.Project != "p" || reader.filters.Cluster != "c" || reader.filters.Namespace != "n" || reader.filters.Tag != "t" {
		t.Fatalf("status %d, historical %v", rec.Code, reader.historical)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/coverage?historical=invalid", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid parameter: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/coverage?primitive=pke", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("coverage search: %d", rec.Code)
	}
	reader.err = errors.New("db down")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/crypto/coverage", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("database error: %d", rec.Code)
	}
}

package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoFieldFiltersAndReferenceSortIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	name := "crypto-fields-" + uuid.NewString()
	now, id := time.Now().UTC(), uuid.New()
	if err := c.InsertSBOM(ctx, &models.SBOM{
		SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "CycloneDX-1.6",
		DocumentName: name, DocumentVersion: "1", Project: name, CreationDate: now, SHA256Hash: uuid.NewString(),
	}); err != nil {
		t.Fatal(err)
	}
	assets := []cbom.Asset{
		{Name: "RSA", UsedByRefs: []string{"a", "b"}, Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Primitive: "signature", ParameterSetIdentifier: "2048"}}},
		{Name: "ECDSA", UsedByRefs: []string{"c"}, Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Primitive: "signature", ParameterSetIdentifier: "256"}}},
		{Name: "TLS", Properties: cbom.CryptoProperties{AssetType: "protocol", Protocol: &cbom.ProtocolProperties{Version: "1.3"}},
			SuiteIndicators: []cbom.SuiteIndicator{{Name: "suite", Classes: []cbom.QuantumClass{cbom.PostQuantum}, UnresolvedRefs: 1}}},
		{Name: "certificate", Properties: cbom.CryptoProperties{AssetType: "certificate", Certificate: &cbom.CertificateProperties{IssuerName: "Example CA"}}},
	}
	if err := c.InsertCrypto(ctx, id, now, "", "", name, assets); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		filter CryptoInventoryFilters
		want   string
	}{
		{CryptoInventoryFilters{Primitive: "SIGN", ParameterSet: "2048"}, "RSA"},
		{CryptoInventoryFilters{ProtocolVersion: "1.3"}, "TLS"},
		{CryptoInventoryFilters{SuiteClass: "pqc"}, "TLS"},
		{CryptoInventoryFilters{SuiteClass: "unresolved"}, "TLS"},
		{CryptoInventoryFilters{CertIssuer: "example"}, "certificate"},
	} {
		tc.filter.Project = name
		got, err := c.QueryCryptoInventoryFiltered(ctx, tc.filter, 1, 50)
		if err != nil || got.Total != 1 || got.Data[0].Name != tc.want {
			t.Fatalf("filter %+v: %+v, %v", tc.filter, got, err)
		}
	}
	none, err := c.QueryCryptoInventoryFiltered(ctx, CryptoInventoryFilters{Project: name, SuiteClass: "hybrid"}, 1, 50)
	if err != nil || none.Total != 0 {
		t.Fatalf("hybrid must not be inferred: %+v, %v", none, err)
	}
	none, err = c.QueryCryptoInventoryFiltered(ctx, CryptoInventoryFilters{Project: name, SuiteClass: "pqc", Primitive: "signature"}, 1, 50)
	if err != nil || none.Total != 0 {
		t.Fatalf("filters must intersect: %+v, %v", none, err)
	}
	got, err := c.QueryCryptoInventoryFiltered(ctx, CryptoInventoryFilters{Project: name, Sort: "references"}, 1, 50)
	if err != nil || got.Total != 4 || got.Data[0].Name != "RSA" || got.Data[1].Name != "ECDSA" {
		t.Fatalf("reference order: %+v, %v", got, err)
	}
}

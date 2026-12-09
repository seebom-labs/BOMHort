package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoInventoryIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	name := "crypto-inventory-" + uuid.NewString()
	now := time.Now().UTC()
	add := func(version, cluster string, assets ...string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		if err := c.InsertSBOM(ctx, &models.SBOM{
			SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "CycloneDX-1.6",
			DocumentName: name, DocumentVersion: version, Project: name, Cluster: cluster,
			CreationDate: now, SHA256Hash: uuid.NewString(),
		}); err != nil {
			t.Fatal(err)
		}

		var parsed []cbom.Asset
		for _, asset := range assets {
			parsed = append(parsed, cbom.Asset{Name: asset, Properties: cbom.CryptoProperties{AssetType: "algorithm"}})
		}
		if err := c.InsertCrypto(ctx, id, now, cluster, "", name, parsed); err != nil {
			t.Fatal(err)
		}
		return id
	}
	add("1.0", "older", "RSA")
	id := add("2.0", "prod", "RSA", "ML-KEM-768")
	add("2.0", "stage", "P-384", "SHA-256")
	search := CryptoInventoryFilters{Project: name, Search: "ml-kem", Class: "pqc"}
	matched, err := c.QueryCryptoInventoryFiltered(ctx, search, 1, 50)
	if err != nil || matched.Total != 1 || matched.Data[0].Name != "ML-KEM-768" {
		t.Fatalf("case-insensitive name search: %+v, %v", matched, err)
	}
	search.Search = "%"
	matched, err = c.QueryCryptoInventoryFiltered(ctx, search, 1, 50)
	if err != nil || matched.Total != 0 {
		t.Fatalf("literal name search: %+v, %v", matched, err)
	}
	result, err := c.QueryCryptoInventory(ctx, name, "", false, 1, 2)
	if err != nil || result.Total != 4 || len(result.Data) != 2 {
		t.Fatalf("latest: %+v, %v", result, err)
	}
	result, err = c.QueryCryptoInventory(ctx, name, "pqc", false, 1, 50)
	if err != nil || result.Total != 1 || len(result.Data) != 1 || result.Data[0].SBOMID != id.String() || result.Data[0].Cluster != "prod" {
		t.Fatalf("pqc: %+v, %v", result, err)
	}
	result, err = c.QueryCryptoInventory(ctx, name, "quantum_reduced", false, 1, 50)
	if err != nil || result.Total != 1 || result.Data[0].Name != "SHA-256" || result.Data[0].QuantumClass != cbom.QuantumReduced {
		t.Fatalf("reduced: %+v, %v", result, err)
	}
	result, err = c.QueryCryptoInventory(ctx, name, "quantum_vulnerable", true, 1, 50)
	if err != nil || result.Total != 3 {
		t.Fatalf("history: %+v, %v", result, err)
	}
	cursor, err := c.StreamCryptoInventory(ctx, name, "quantum_vulnerable", true)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for cursor.Next() {
		if cursor.Item().QuantumClass != cbom.QuantumVulnerable {
			t.Fatalf("unexpected stream item: %+v", cursor.Item())
		}
		count++
	}
	if err := cursor.Err(); err != nil || count != 3 {
		t.Fatalf("stream count %d, error %v", count, err)
	}
	if err := cursor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertCrypto(ctx, id, now.Add(time.Second), "prod", "", name,
		[]cbom.Asset{{Name: "ML-KEM-768", Properties: cbom.CryptoProperties{AssetType: "algorithm"}}}); err != nil {
		t.Fatal(err)
	}
	result, err = c.QueryCryptoInventory(ctx, name, "quantum_vulnerable", false, 1, 50)
	if err != nil || result.Total != 1 || result.Data[0].Cluster != "stage" {
		t.Fatalf("replaced generation: %+v, %v", result, err)
	}
}

func TestCryptoInventoryCurveIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	name := "crypto-curves-" + uuid.NewString()
	now, id := time.Now().UTC(), uuid.New()
	if err := c.InsertSBOM(ctx, &models.SBOM{
		SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "CycloneDX-1.6",
		DocumentName: name, DocumentVersion: "1", Project: name, CreationDate: now, SHA256Hash: uuid.NewString(),
	}); err != nil {
		t.Fatal(err)
	}
	assets := []cbom.Asset{
		{Name: "custom", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "P-256"}}},
		{Name: "ML-KEM-768", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "P-256"}}},
		{Name: "SECP384R1MLKEM768", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "P-384"}}},
		{Name: "other", Properties: cbom.CryptoProperties{AssetType: "algorithm"}},
		{Name: "protocol", Properties: cbom.CryptoProperties{AssetType: "protocol", Algorithm: &cbom.AlgorithmProperties{Curve: "P-256"}}},
	}
	if err := c.InsertCrypto(ctx, id, now, "", "", name, assets); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		class string
		count uint64
	}{
		{"quantum_vulnerable", 1}, {"pqc", 1}, {"hybrid", 0}, {"unknown", 3},
	} {
		result, err := c.QueryCryptoInventory(ctx, name, tc.class, false, 1, 50)
		if err != nil || result.Total != tc.count {
			t.Fatalf("%s: %+v, %v", tc.class, result, err)
		}
		for _, item := range result.Data {
			if string(item.QuantumClass) != tc.class {
				t.Fatalf("%s: inconsistent item %+v", tc.class, item)
			}
		}
	}
}

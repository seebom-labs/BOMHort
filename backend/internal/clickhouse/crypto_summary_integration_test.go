package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoSummaryMatchesInventoryIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	name := "crypto-summary-" + uuid.NewString()
	now := time.Now().UTC()
	id := uuid.New()
	if err := c.InsertSBOM(ctx, &models.SBOM{
		SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "CycloneDX-1.6",
		DocumentName: name, DocumentVersion: "2", Project: name, Cluster: "prod", Namespace: "ns", Tags: []string{"cncf"},
		CreationDate: now, SHA256Hash: uuid.NewString(),
	}); err != nil {
		t.Fatal(err)
	}
	assets := []cbom.Asset{
		{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Primitive: "signature"}}},
		{Name: "SHA-256", Properties: cbom.CryptoProperties{AssetType: "algorithm"}},
		{Name: "ML-KEM-768", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "P-256"}}},
		{Name: "X25519MLKEM768", Properties: cbom.CryptoProperties{AssetType: "algorithm"}},
		{Name: "custom", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "P-256"}}},
		{Name: "ECDSA-secp224r1", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "secp224r1"}}},
		{Name: "unclassified", Properties: cbom.CryptoProperties{AssetType: "certificate"}},
		{Name: "curve-1.7", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{EllipticCurve: "nist/P-256"}}},
	}
	if err := c.InsertCrypto(ctx, id, now, "prod", "ns", name, assets); err != nil {
		t.Fatal(err)
	}
	filters := CryptoInventoryFilters{Project: name, Version: "2", Cluster: "prod", Namespace: "ns", Tag: "cncf"}
	summary, err := c.QueryCryptoSummary(ctx, filters)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 8 || summary.QuantumVulnerable != 4 || summary.QuantumReduced != 1 || summary.PostQuantum != 1 || summary.Hybrid != 1 || summary.Unknown != 1 {
		t.Fatalf("summary: %+v", summary)
	}
	if len(summary.Primitives) != 2 || summary.Primitives[0].Primitive != "(unspecified)" || summary.Primitives[0].Count != 6 || summary.Primitives[1].Primitive != "signature" || summary.Primitives[1].Count != 1 {
		t.Fatalf("primitives: %+v", summary.Primitives)
	}
	for class, want := range map[string]uint64{
		"quantum_vulnerable": summary.QuantumVulnerable, "quantum_reduced": summary.QuantumReduced,
		"pqc": summary.PostQuantum, "hybrid": summary.Hybrid, "unknown": summary.Unknown,
	} {
		filters.Class = class
		items, err := c.QueryCryptoInventoryFiltered(ctx, filters, 1, 50)
		if err != nil || items.Total != want {
			t.Errorf("%s: inventory %+v, want %d, error %v", class, items, want, err)
		}
	}
	filters.Class = ""
	filters.Version = "missing"
	summary, err = c.QueryCryptoSummary(ctx, filters)
	if err != nil || summary.Total != 0 {
		t.Fatalf("version selection: %+v, %v", summary, err)
	}
}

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
		{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Primitive: "signature", CryptoFunctions: []string{"sign"}}}},
		{Name: "SHA-256", Properties: cbom.CryptoProperties{AssetType: "algorithm"}},
		{Name: "ML-KEM-768", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "P-256", CryptoFunctions: []string{"sign"}}}},
		{Name: "X25519MLKEM768", Properties: cbom.CryptoProperties{AssetType: "algorithm"}},
		{Name: "SecP384r1MLKEM1024", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "P-384"}}},
		{Name: "SECP384R1MLKEM768", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "P-384"}}},
		{Name: "custom", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "P-256"}}},
		{Name: "ECDSA-secp224r1", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "secp224r1"}}},
		{Name: "unclassified", Properties: cbom.CryptoProperties{AssetType: "certificate"}},
		{Name: "curve-1.7", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{EllipticCurve: "nist/P-256"}}},
		{Name: "TLS", Properties: cbom.CryptoProperties{AssetType: "protocol"}, SuiteIndicators: []cbom.SuiteIndicator{
			{Name: "one", Classes: []cbom.QuantumClass{cbom.PostQuantum}, UnresolvedRefs: 1},
			{Name: "two", Classes: []cbom.QuantumClass{cbom.Hybrid}},
			{Name: "empty", Classes: []cbom.QuantumClass{}},
		}},
		{Name: "TLS legacy", Properties: cbom.CryptoProperties{AssetType: "protocol"}},
	}
	if err := c.InsertCrypto(ctx, id, now, "prod", "ns", name, assets); err != nil {
		t.Fatal(err)
	}
	filters := CryptoInventoryFilters{Project: name, Version: "2", Cluster: "prod", Namespace: "ns", Tag: "cncf"}
	summary, err := c.QueryCryptoSummary(ctx, filters)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 12 || summary.QuantumVulnerable != 4 || summary.QuantumReduced != 1 || summary.PostQuantum != 1 || summary.Hybrid != 2 || summary.Unknown != 4 {
		t.Fatalf("summary: %+v", summary)
	}
	if len(summary.Primitives) != 2 || summary.Primitives[0].Primitive != "(unspecified)" || summary.Primitives[0].Count != 8 || summary.Primitives[1].Primitive != "signature" || summary.Primitives[1].Count != 1 {
		t.Fatalf("primitives: %+v", summary.Primitives)
	}
	a, err := c.QueryCryptoAgility(ctx, filters)
	if err != nil {
		t.Fatal(err)
	}
	if a.Suites != 3 || a.SuitesPQC != 1 || a.SuitesHybrid != 1 || a.SuitesUnresolved != 2 || a.ProtocolsWithoutSuites != 1 ||
		a.AlgorithmsWithoutFunction != 7 || len(a.Functions) != 1 || a.Functions[0].Function != "sign" || a.Functions[0].Algorithms != 2 {
		t.Fatalf("agility: %+v", a)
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

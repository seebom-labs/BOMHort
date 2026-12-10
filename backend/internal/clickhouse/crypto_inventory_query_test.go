package clickhouse

import (
	"strings"
	"testing"
)

func TestCryptoInventoryClassificationUsesCycloneDX17EllipticCurve(t *testing.T) {
	for _, class := range []string{"quantum_vulnerable", "unknown"} {
		query, _, err := cryptoInventoryFrom(CryptoInventoryFilters{Class: class, Historical: true})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(query, "'ellipticCurve'") || !strings.Contains(query, "'^.*/'") {
			t.Errorf("%s selector does not account for qualified ellipticCurve values: %s", class, query)
		}
	}
}

func TestCryptoInventoryAssetFilters(t *testing.T) {
	query, args, err := cryptoInventoryFrom(CryptoInventoryFilters{
		Primitive: "sig", ParameterSet: "2048", ProtocolVersion: "1.2", CertIssuer: "issuer", Historical: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"'primitive'", "'parameterSetIdentifier'", "'version'", "'issuerName'"} {
		if !strings.Contains(query, field) {
			t.Errorf("missing selector %s", field)
		}
	}
	if len(args) != 12 || args[8] != "sig" || args[11] != "issuer" {
		t.Fatalf("unexpected parameters: %v", args)
	}
	if !strings.Contains(cryptoOrder(CryptoInventoryFilters{Sort: "references"}), "used_by_refs") {
		t.Fatal("reference sort missing")
	}
}

func TestCryptoInventoryRestrictsAssetsToLatestInspectionGeneration(t *testing.T) {
	query, _, err := cryptoInventoryFrom(CryptoInventoryFilters{Historical: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(query, cryptoAssetsLatest) ||
		!strings.Contains(cryptoAssetsLatest, "(sbom_id, generation) IN") {
		t.Fatalf("inventory does not prune superseded inspection generations: %s", query)
	}
}

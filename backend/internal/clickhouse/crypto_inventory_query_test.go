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

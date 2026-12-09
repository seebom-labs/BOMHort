package sbom

import (
	"strings"
	"testing"
)

func TestCycloneDXEndpointEvidenceWithoutAssets(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-01-02T03:04:05Z"},"components":[{"type":"application","bom-ref":"service","name":"service","properties":[{"name":"tls:default:group","value":"X25519"}]}]}`
	result, err := Parse(strings.NewReader(input), "test.json", "hash")
	if err != nil || !result.CryptoInspected || len(result.CryptoAssets) != 0 ||
		result.CryptoEvidence.Source == nil || result.CryptoEvidence.Source.Timestamp != "2026-01-02T03:04:05Z" ||
		len(result.CryptoEvidence.Endpoints) != 1 || result.CryptoEvidence.Endpoints[0].DefaultProbe.Group != "X25519" {
		t.Fatalf("result %+v error %v", result, err)
	}
}

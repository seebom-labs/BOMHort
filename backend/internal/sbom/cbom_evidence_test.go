package sbom

import (
	"reflect"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
)

func TestCycloneDXEndpointEvidenceWithoutAssets(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-01-02T03:04:05Z"},"components":[{"type":"application","bom-ref":"service","name":"service","properties":[{"name":"tls:default:group","value":"X25519"}]}]}`
	result, err := Parse(strings.NewReader(input), "test.json", "hash", false)
	if err != nil || !result.CryptoInspected || len(result.CryptoAssets) != 0 ||
		result.CryptoEvidence.Source == nil || result.CryptoEvidence.Source.Timestamp != "2026-01-02T03:04:05Z" ||
		len(result.CryptoEvidence.Endpoints) != 1 || result.CryptoEvidence.Endpoints[0].DefaultProbe.Group != "X25519" {
		t.Fatalf("result %+v error %v", result, err)
	}
}

func TestCycloneDXFastPathMatchesCryptoExtraction(t *testing.T) {
	tests := map[string]string{
		"empty": `{"bomFormat":"CycloneDX","specVersion":"1.6"}`,
		"metadata object tools": `{"bomFormat":"CycloneDX","metadata":{"timestamp":"2026-01-02T03:04:05Z",
				"tools":{"components":[{"name":"scanner"},{"name":"  "}],"services":[{"name":"ignored"}]},
				"component":{"type":"application","description":"source\ntext",
					"components":[{"type":"library","bom-ref":"lib","name":"lib"}]}}}`,
		"legacy tools": `{"bomFormat":"CycloneDX","metadata":{"tools":[{"name":"old"}]}}`,
		"nested endpoint": `{"bomFormat":"CycloneDX","components":[{"type":"library","components":[
				{"type":"application","bom-ref":"e","properties":[{"name":"tls:default:group","value":"X25519"}]}]}],
				"dependencies":[{"ref":"e","dependsOn":[]}]}`,
		"nested crypto": `{"bomFormat":"CycloneDX","metadata":{"component":{"components":[
				{"type":"cryptographic\u002dasset","bom-ref":"a","name":"RSA"}]}}}`,
		"noncrypto properties": `{"bomFormat":"CycloneDX","components":[{"type":"library","cryptoProperties":{"assetType":"algorithm"},"properties":[{"name":"unrelated","value":"value"}]}]}`,
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			assets, evidence, err := cbom.ExtractDocument(strings.NewReader(input))
			if err != nil {
				t.Fatal(err)
			}
			result, err := Parse(strings.NewReader(input), "test.json", "hash", false)
			if err != nil {
				t.Fatal(err)
			}
			if !result.CryptoInspected || !reflect.DeepEqual(result.CryptoAssets, assets) || !reflect.DeepEqual(result.CryptoEvidence, evidence) {
				t.Fatalf("got assets %+v evidence %+v, want assets %+v evidence %+v",
					result.CryptoAssets, result.CryptoEvidence, assets, evidence)
			}
		})
	}
}

func TestCycloneDXFastPathToleratesNonconformingCryptoProperties(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","metadata":{"component":{"type":"application","description":{"text":"source"}}},
		"components":[{"type":"cryptographic-asset","bom-ref":"rsa","name":"RSA-PSS",
			"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"classicalSecurityLevel":"invalid"}}}]}`
	assets, _, err := cbom.ExtractDocument(strings.NewReader(input))
	if err != nil || len(assets) != 1 {
		t.Fatalf("crypto extraction rejected optional nonconforming metadata: assets=%+v err=%v", assets, err)
	}
	result, err := Parse(strings.NewReader(input), "test.json", "hash", false)
	if err != nil || !result.CryptoInspected || len(result.CryptoAssets) != 1 {
		t.Fatalf("fast path rejected optional nonconforming metadata: result=%+v err=%v", result, err)
	}
}

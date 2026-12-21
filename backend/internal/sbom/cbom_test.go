package sbom

import (
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
)

func TestCycloneDXCryptoAssets(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","specVersion":"1.6",
	 "metadata":{"component":{"type":"application","bom-ref":"root","name":"app","version":"1"}},
	 "components":[
	  {"type":"library","bom-ref":"a","name":"a"},
	  {"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm"}},
	  {"type":"library","bom-ref":"b","name":"b"}],
	 "dependencies":[{"ref":"root","dependsOn":["a"]},{"ref":"a","dependsOn":["crypto","b"]}]}`
	for _, protobom := range []bool{false, true} {
		t.Run(map[bool]string{false: "builtin", true: "protobom"}[protobom], func(t *testing.T) {
			SetUseProtobom(protobom)
			t.Cleanup(func() { SetUseProtobom(false) })
			result, err := Parse(strings.NewReader(input), "test.json", "hash", false)
			if err != nil {
				t.Fatal(err)
			}

			if !result.CryptoInspected || len(result.CryptoAssets) != 1 || cbom.Classify(result.CryptoAssets[0]) != cbom.QuantumVulnerable {
				t.Fatalf("assets: %+v", result.CryptoAssets)
			}
			p := result.Packages
			if len(p.PackageNames) != 2 || p.PackageNames[0] != "a" || p.PackageNames[1] != "b" ||
				len(p.RelSourceIndices) != 1 || p.RelSourceIndices[0] != 0 || p.RelTargetIndices[0] != 1 {
				t.Fatalf("packages/edges: %+v", p)
			}
		})
	}
}

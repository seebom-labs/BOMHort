package sbom

import (
	"strings"
	"testing"
)

func TestCycloneDXNestedComponentsWithCrypto(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","specVersion":"1.6",
	 "metadata":{"component":{"name":"root","bom-ref":"root","components":[{"type":"library","name":"metadata-child","bom-ref":"m"}]}},
	 "components":[{"type":"library","name":"parent","bom-ref":"p","components":[
	  {"type":"cryptographic-asset","bom-ref":"rsa","name":"RSA","cryptoProperties":{"assetType":"algorithm"},
	   "components":[{"type":"library","name":"nested","bom-ref":"n"}]}]}],
	 "dependencies":[{"ref":"root","dependsOn":["p","m"]},{"ref":"p","dependsOn":["rsa","n"]}]}`
	for _, protobom := range []bool{false, true} {
		t.Run(map[bool]string{false: "builtin", true: "protobom"}[protobom], func(t *testing.T) {
			SetUseProtobom(protobom)
			t.Cleanup(func() { SetUseProtobom(false) })
			result, err := Parse(strings.NewReader(input), "test.json", "hash", false)
			if err != nil {
				t.Fatal(err)
			}
			p := result.Packages
			if len(result.CryptoAssets) != 1 || len(p.PackageNames) != 3 ||
				p.PackageNames[0] != "parent" || p.PackageNames[1] != "nested" || p.PackageNames[2] != "metadata-child" ||
				len(p.RelSourceIndices) != 1 || p.RelSourceIndices[0] != 0 || p.RelTargetIndices[0] != 1 {
				t.Fatalf("assets %+v, packages %+v", result.CryptoAssets, p)
			}
		})
	}
}

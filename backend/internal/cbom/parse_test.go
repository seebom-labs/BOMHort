package cbom

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestExtractMixedAndNestedAssets(t *testing.T) {
	input := `{
	  "bomFormat":"CycloneDX", "specVersion":"1.6",
	  "metadata":{"component":{"type":"application","name":"app","components":[
	    {"type":"cryptographic-asset","bom-ref":"rsa","name":"RSA-2048",
	     "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature","parameterSetIdentifier":"2048","classicalSecurityLevel":112}}}
	  ]}},
	  "components":[
	    {"type":"library","bom-ref":"lib","name":"library"},
	    {"type":"cryptographic-asset","bom-ref":"kem","name":"ML-KEM-768",
	     "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"kem","nistQuantumSecurityLevel":3}}},
	    {"type":"cryptographic-asset","name":"unknown"},
	    {"type":"cryptographic-asset","bom-ref":"key","name":"key",
	     "cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"private-key","value":"must-not-be-copied"}}}
	  ],
	  "dependencies":[{"ref":"lib","dependsOn":["rsa","kem"]},{"ref":"app","dependsOn":["rsa"]}]
	}`
	assets, err := Extract(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 4 {
		t.Fatalf("got %d assets, want 4", len(assets))
	}
	if assets[0].Name != "RSA-2048" || !reflect.DeepEqual(assets[0].UsedByRefs, []string{"lib", "app"}) {
		t.Errorf("RSA asset: %+v", assets[0])
	}
	if !reflect.DeepEqual(assets[0].UsedByComponents, []ComponentRef{{Ref: "lib", Name: "library"}}) {
		t.Errorf("resolved references: %+v", assets[0].UsedByComponents)
	}
	if a := assets[0].Properties.Algorithm; a == nil || a.ParameterSetIdentifier != "2048" || a.ClassicalSecurityLevel == nil || *a.ClassicalSecurityLevel != 112 {
		t.Errorf("RSA properties: %+v", a)
	}
	if a := assets[1].Properties.Algorithm; a == nil || a.NISTQuantumSecurityLevel == nil || *a.NISTQuantumSecurityLevel != 3 {
		t.Errorf("ML-KEM properties: %+v", a)
	}
	if assets[2].Properties.AssetType != "" || len(assets[2].UsedByRefs) != 0 {
		t.Errorf("unknown asset: %+v", assets[2])
	}
	if assets[3].Properties.RelatedMaterial == nil || assets[3].Properties.RelatedMaterial.Type != "private-key" {
		t.Errorf("material metadata: %+v", assets[3])
	}
	encoded, err := json.Marshal(assets)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "must-not-be-copied") {
		t.Error("extracted assets contain private key material")
	}
}

func TestExtractRejectsInvalidDocuments(t *testing.T) {
	for _, input := range []string{`{"bomFormat":"SPDX"}`, `{"bomFormat":"CycloneDX",`, `{"bomFormat":"CycloneDX"} true`, `{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","cryptoProperties":{"algorithmProperties":{"classicalSecurityLevel":"bad"}}}]}`} {
		if _, err := Extract(strings.NewReader(input)); err == nil {
			t.Errorf("expected error for %s", input)
		}
	}

}

func TestExtractCryptoPropertyReferences(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","components":[
		  {"type":"cryptographic-asset","bom-ref":"alg","name":"ECDSA","cryptoProperties":{"assetType":"algorithm"}},
		  {"type":"cryptographic-asset","bom-ref":"cert","name":"cert","cryptoProperties":{"assetType":"certificate","certificateProperties":{"signatureAlgorithmRef":"alg"}}},
		  {"type":"cryptographic-asset","bom-ref":"key","name":"key","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"algorithmRef":"alg","securedBy":{"mechanism":"software","algorithmRef":"alg"},"value":"secret"}}},
		  {"type":"cryptographic-asset","bom-ref":"protocol","name":"IKE","cryptoProperties":{"assetType":"protocol","protocolProperties":{"cryptoRefArray":["alg"],"cipherSuites":[{"name":"suite","algorithms":["alg"]}],"ikev2TransformTypes":{"ke":["alg"],"esn":true}}}}
		],"dependencies":[{"ref":"protocol","dependsOn":["alg"]}]}`
	assets, err := Extract(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}

	if got, want := assets[0].UsedByRefs, []string{"protocol", "cert", "key"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("references = %v, want %v", got, want)
	}
	if assets[1].SignatureAlgorithm != "ECDSA" {
		t.Fatalf("certificate signature reference not resolved: %+v", assets[1])
	}
	if assets[2].Properties.RelatedMaterial.SecuredBy.AlgorithmRef != "alg" ||
		assets[3].Properties.Protocol.IKEv2TransformTypes.ExtendedSequenceNumbers == nil ||
		!*assets[3].Properties.Protocol.IKEv2TransformTypes.ExtendedSequenceNumbers {
		t.Fatal("declared metadata was not retained")
	}
	encoded, err := json.Marshal(assets)
	if err != nil || strings.Contains(string(encoded), "secret") {
		t.Fatalf("unsafe material in extracted output: %v", err)
	}
}

func TestExtractIgnoresAmbiguousReferences(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","components":[
	  {"type":"cryptographic-asset","bom-ref":"dup","name":"RSA"},
	  {"type":"library","bom-ref":"dup","name":"library"},
	  {"type":"cryptographic-asset","bom-ref":"unique","name":"ECDSA"},
	  {"type":"cryptographic-asset","bom-ref":"source","name":"cert","cryptoProperties":{"certificateProperties":{"signatureAlgorithmRef":"dup"}}}
	],"dependencies":[{"ref":"source","dependsOn":["dup","unique","unique"]},{"ref":"dup","dependsOn":["unique"]}]}`
	assets, err := Extract(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(assets[0].UsedByRefs) != 0 || !reflect.DeepEqual(assets[1].UsedByRefs, []string{"source"}) {
		t.Fatalf("ambiguous or duplicate references retained: %+v", assets)
	}
	if !reflect.DeepEqual(assets[1].UsedByComponents, []ComponentRef{{Ref: "source", Name: "cert"}}) {
		t.Fatalf("incorrect component names: %+v", assets[1].UsedByComponents)
	}
	if assets[2].SignatureAlgorithm != "" {
		t.Fatalf("ambiguous signature reference resolved: %+v", assets[2])
	}
}

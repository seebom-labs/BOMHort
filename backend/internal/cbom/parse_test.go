package cbom

import (
	"encoding/json"
	"fmt"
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
	for _, input := range []string{`{"bomFormat":"SPDX"}`, `{"bomFormat":"CycloneDX",`, `{"bomFormat":"CycloneDX"} true`} {
		if _, err := Extract(strings.NewReader(input)); err == nil {
			t.Errorf("expected error for %s", input)
		}
	}
}

func TestExtractToleratesNonconformingCryptoMetadata(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","metadata":{"component":{"description":{"text":"ignored"}}},
		"components":[{"type":"cryptographic-asset","name":"RSA-PSS","cryptoProperties":{"assetType":"algorithm",
		"algorithmProperties":{"certificationLevel":"FIPS 140-3","classicalSecurityLevel":"112",
		"parameterSetIdentifier":2048,"nistQuantumSecurityLevel":"3","cryptoFunctions":"sign"}}},
		{"type":"cryptographic-asset","name":"protocol","cryptoProperties":{"assetType":"protocol",
		"protocolProperties":{"version":1.3}}},
		{"type":"cryptographic-asset","name":"material","cryptoProperties":{"assetType":"related-crypto-material",
		"relatedCryptoMaterialProperties":{"size":"256"}}}]}`
	assets, err := Extract(strings.NewReader(input))
	if err != nil || len(assets) != 3 {
		t.Fatalf("extract: assets=%+v err=%v", assets, err)
	}
	properties := assets[0].Properties.Algorithm
	if properties == nil || !reflect.DeepEqual(properties.CertificationLevel, []string{"FIPS 140-3"}) ||
		properties.ClassicalSecurityLevel == nil || *properties.ClassicalSecurityLevel != 112 ||
		properties.ParameterSetIdentifier != "2048" || properties.NISTQuantumSecurityLevel == nil ||
		*properties.NISTQuantumSecurityLevel != 3 || !reflect.DeepEqual(properties.CryptoFunctions, []string{"sign"}) {
		t.Fatalf("metadata was not normalized: %+v", properties)
	}
	if protocol := assets[1].Properties.Protocol; protocol == nil || protocol.Version != "1.3" {
		t.Fatalf("numeric protocol version was not normalized: %+v", protocol)
	}
	if material := assets[2].Properties.RelatedMaterial; material == nil || material.Size == nil || *material.Size != 256 {
		t.Fatalf("string material size was not normalized: %+v", material)
	}
}

func TestExtractToleratesCertificateAndSuiteTypes(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","components":[
		{"type":"cryptographic-asset","name":"cert","cryptoProperties":{"assetType":"certificate",
		"certificateProperties":{"notValidAfter":1893456000,"subjectName":"x"}}},
		{"type":"cryptographic-asset","name":"tls","cryptoProperties":{"assetType":"protocol",
		"protocolProperties":{"type":"tls","cipherSuites":[{"name":"s","algorithms":"rsa"}]}}},
		{"type":"cryptographic-asset","name":"bad","cryptoProperties":{"assetType":"algorithm","oid":7,
		"algorithmProperties":{"primitive":"signature"}}}]}`
	assets, err := Extract(strings.NewReader(input))
	if err != nil || len(assets) != 3 {
		t.Fatalf("extract: assets=%+v err=%v", assets, err)
	}
	if c := assets[0].Properties.Certificate; c == nil || c.NotValidAfter != "1893456000" || c.SubjectName != "x" {
		t.Fatalf("certificate: %+v", c)
	}
	if p := assets[1].Properties.Protocol; p == nil || !reflect.DeepEqual(p.CipherSuites[0].Algorithms, []string{"rsa"}) {
		t.Fatalf("protocol: %+v", p)
	}
	if a := assets[2].Properties.Algorithm; a == nil || a.Primitive != "signature" {
		t.Fatalf("algorithm lost: %+v", a)
	}
}

func TestExtractBoundsCopiedSignatureAlgorithmNames(t *testing.T) {
	var input strings.Builder
	const certificates = 5000
	input.WriteString(`{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","bom-ref":"alg","name":"`)
	input.WriteString(strings.Repeat("x", 200_000))
	input.WriteString(`","cryptoProperties":{"assetType":"algorithm"}}`)
	for i := 0; i < certificates; i++ {
		fmt.Fprintf(&input, `,{"type":"cryptographic-asset","bom-ref":"cert-%d","name":"cert","cryptoProperties":{"assetType":"certificate","certificateProperties":{"signatureAlgorithmRef":"alg"}}}`, i)
	}
	input.WriteString(`]}`)
	assets, err := Extract(strings.NewReader(input.String()))
	if err != nil || len(assets) != certificates+1 {
		t.Fatalf("extract: assets=%d err=%v", len(assets), err)
	}
	for _, asset := range assets[1:] {
		if len(asset.SignatureAlgorithm) > 512 || !asset.SignatureAlgorithmTruncated {
			t.Fatalf("signature algorithm copy is not bounded: length=%d truncated=%t", len(asset.SignatureAlgorithm), asset.SignatureAlgorithmTruncated)
		}
	}
}

func TestExtractBoundsUsedByReferences(t *testing.T) {
	var input strings.Builder
	input.WriteString(`{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","bom-ref":"alg","name":"RSA"},{"type":"library","bom-ref":"source","name":"`)
	input.WriteString(strings.Repeat("x", 2048))
	input.WriteString(`"}],"dependencies":[{"ref":"source","dependsOn":["alg"]}]}`)
	assets, err := Extract(strings.NewReader(input.String()))
	if err != nil || len(assets) != 1 {
		t.Fatalf("extract: assets=%+v err=%v", assets, err)
	}
	if len(assets[0].UsedByRefs) != 1 || len(assets[0].UsedByComponents) != 1 ||
		len(assets[0].UsedByComponents[0].Name) > 512 || !assets[0].UsedByTruncated {
		t.Fatalf("reference data not bounded: %+v", assets[0])
	}
}

func TestExtractDropsOversizedUsedByReference(t *testing.T) {
	ref := strings.Repeat("x", 1025)
	input := `{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","bom-ref":"alg","name":"RSA"},{"type":"library","bom-ref":` +
		fmt.Sprintf("%q", ref) + `,"name":"library"}],"dependencies":[{"ref":` + fmt.Sprintf("%q", ref) + `,"dependsOn":["alg"]}]}`
	assets, err := Extract(strings.NewReader(input))
	if err != nil || len(assets) != 1 {
		t.Fatalf("extract: assets=%+v err=%v", assets, err)
	}
	if len(assets[0].UsedByRefs) != 0 || !assets[0].UsedByTruncated {
		t.Fatalf("oversized reference retained: %+v", assets[0])
	}
}

func TestExtractCapsReferenceCountPerAsset(t *testing.T) {
	var input strings.Builder
	input.WriteString(`{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","bom-ref":"alg","name":"RSA"}`)
	var dependencies []string
	for i := 0; i < 130; i++ {
		ref := fmt.Sprintf("source-%03d", i)
		fmt.Fprintf(&input, `,{"type":"library","bom-ref":%q,"name":"library"}`, ref)
		dependencies = append(dependencies, fmt.Sprintf(`{"ref":%q,"dependsOn":["alg"]}`, ref))
	}
	input.WriteString(`],"dependencies":[`)
	input.WriteString(strings.Join(dependencies, ","))
	input.WriteString(`]}`)
	assets, err := Extract(strings.NewReader(input.String()))
	if err != nil || len(assets) != 1 {
		t.Fatalf("extract: assets=%+v err=%v", assets, err)
	}
	if len(assets[0].UsedByRefs) != 128 || !assets[0].UsedByTruncated {
		t.Fatalf("reference cap not applied: count=%d truncated=%v", len(assets[0].UsedByRefs), assets[0].UsedByTruncated)
	}
}

func TestExtractCapsReferenceCountPerDocument(t *testing.T) {
	var input, targets strings.Builder
	input.WriteString(`{"bomFormat":"CycloneDX","components":[`)
	for i := 0; i < 4097; i++ {
		if i > 0 {
			input.WriteByte(',')
			targets.WriteByte(',')
		}
		ref := fmt.Sprintf("asset-%04d", i)
		fmt.Fprintf(&input, `{"type":"cryptographic-asset","bom-ref":%q,"name":"RSA"}`, ref)
		fmt.Fprintf(&targets, "%q", ref)
	}
	input.WriteString(`],"dependencies":[{"ref":"source","dependsOn":[`)
	input.WriteString(targets.String())
	input.WriteString(`]}],"metadata":{"component":{"type":"application","bom-ref":"source","name":"app"}}}`)
	assets, err := Extract(strings.NewReader(input.String()))
	if err != nil || len(assets) != 4097 {
		t.Fatalf("extract: count=%d err=%v", len(assets), err)
	}
	if len(assets[0].UsedByRefs) != 1 || assets[0].UsedByTruncated ||
		len(assets[len(assets)-1].UsedByRefs) != 0 || !assets[len(assets)-1].UsedByTruncated {
		t.Fatalf("document cap not applied at expected assets: first=%+v last=%+v", assets[0], assets[len(assets)-1])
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

func TestExtractCycloneDX17CryptoProperties(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
	  {"type":"cryptographic-asset","bom-ref":"alg","name":"custom","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"key-agree","ellipticCurve":"nist/P-256"}}},
	  {"type":"cryptographic-asset","bom-ref":"protocol","name":"IKE","cryptoProperties":{"assetType":"protocol","protocolProperties":{"ikev2TransformTypes":{"encr":[{"name":"ENCR_AES_GCM_16","keyLength":256,"algorithm":"alg"}],"prf":[{"name":"PRF_HMAC_SHA2_256","algorithm":"alg"}],"integ":[{"name":"AUTH_HMAC_SHA2_256_128","algorithm":"alg"}],"ke":[{"group":31,"algorithm":"alg"}],"auth":[{"name":"RSA_SIG","algorithm":"alg"}],"esn":true},"relatedCryptographicAssets":[{"type":"algorithm","ref":"alg"}]}}},
	  {"type":"cryptographic-asset","bom-ref":"cert","name":"certificate","cryptoProperties":{"assetType":"certificate","certificateProperties":{"relatedCryptographicAssets":[{"type":"publicKey","ref":"alg"}]}}},
	  {"type":"cryptographic-asset","bom-ref":"key","name":"key","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"relatedCryptographicAssets":[{"type":"algorithm","ref":"alg"}]}}}
	]}`
	assets, err := Extract(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if curve := assets[0].Properties.Algorithm.EllipticCurve; curve != "nist/P-256" {
		t.Fatalf("elliptic curve = %q", curve)
	}
	if got, want := assets[0].UsedByRefs, []string{"protocol", "cert", "key"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("related references = %v, want %v", got, want)
	}
	encoded, err := json.Marshal(assets)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		`"ellipticCurve":"nist/P-256"`,
		`"keyLength":256`,
		`"group":31`,
		`"name":"ENCR_AES_GCM_16"`,
		`"relatedCryptographicAssets":[{"type":"algorithm","ref":"alg"}]`,
	} {
		if !strings.Contains(string(encoded), field) {
			t.Errorf("extracted metadata does not contain %s: %s", field, encoded)
		}
	}
}

func TestIKETransformsSanitizeIngestAndStoredAssets(t *testing.T) {
	transforms := `{"encr":[{"name":"AES","keyLength":256,"algorithm":"alg","privateKey":{"value":"secret-encr"},"group":7}],
		"prf":[{"name":"PRF","algorithm":"alg","secret":"secret-prf"}],
		"integ":[{"name":"INTEG","algorithm":"alg","value":"secret-integ"}],
		"ke":[{"group":31,"algorithm":"alg","keyLength":128,"secret":"secret-ke"},"alg"],
		"auth":[{"name":"AUTH","algorithm":"alg","secret":"secret-auth"}],"esn":true}`
	input := `{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","bom-ref":"alg","cryptoProperties":{"assetType":"algorithm"}},{"type":"cryptographic-asset","bom-ref":"ike","cryptoProperties":{"assetType":"protocol","protocolProperties":{"ikev2TransformTypes":` + transforms + `}}}]}`
	assets, err := Extract(strings.NewReader(input))
	if err != nil || len(assets) != 2 || !reflect.DeepEqual(assets[0].UsedByRefs, []string{"ike"}) {
		t.Fatalf("ingest: %+v %v", assets, err)
	}
	stored := `{"name":"IKE","properties":{"assetType":"protocol","protocolProperties":{"ikev2TransformTypes":` + transforms + `}}}`
	var old Asset
	if err := json.Unmarshal([]byte(stored), &old); err != nil {
		t.Fatal(err)
	}
	for _, asset := range []Asset{assets[1], old} {
		raw, err := json.Marshal(asset)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"secret-", `"privateKey"`, `"group":7`, `"keyLength":128`} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("unsafe nonstandard field %s: %s", bad, raw)
			}
		}
		for _, good := range []string{`"name":"AES"`, `"keyLength":256`, `"group":31`, `"algorithm":"alg"`, `"ke":[{"group":31,"algorithm":"alg"},"alg"]`, `"esn":true`} {
			if !strings.Contains(string(raw), good) {
				t.Errorf("lost standard field %s: %s", good, raw)
			}
		}
	}
}

func TestIKEEmptyArraysStayEmpty(t *testing.T) {
	var transforms IKEv2Transforms
	if err := json.Unmarshal([]byte(`{"encr":[],"prf":null}`), &transforms); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(transforms)
	if err != nil || !strings.Contains(string(raw), `"encr":[]`) || !strings.Contains(string(raw), `"prf":null`) {
		t.Fatalf("empty arrays: %s (%v)", raw, err)
	}
}

func TestExtractIgnoresAmbiguousReferences(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","components":[
	  {"type":"cryptographic-asset","bom-ref":"dup","name":"RSA"},
	  {"type":"library","bom-ref":"dup","name":"library"},
	  {"type":"cryptographic-asset","bom-ref":"unique","name":"ECDSA"},
	  {"type":"cryptographic-asset","bom-ref":"source","name":"cert","cryptoProperties":{"certificateProperties":{"signatureAlgorithmRef":"dup","relatedCryptographicAssets":[{"type":"algorithm","ref":"dup"}]}}}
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

func TestExtractDependenciesProvidesReferences(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","components":[
	  {"type":"cryptographic-asset","bom-ref":"alg","name":"RSA"},
	  {"type":"library","bom-ref":"provider","name":"provider"}],
	  "dependencies":[{"ref":"provider","provides":["alg"]}]}`
	assets, err := Extract(strings.NewReader(input))
	if err != nil || len(assets) != 1 || !reflect.DeepEqual(assets[0].UsedByRefs, []string{"provider"}) {
		t.Fatalf("provides reference: assets=%+v err=%v", assets, err)
	}
}

func TestExtractNestedEscapedAssetsAndDependencyDeduplication(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","components":[
	  {"type":"library","bom-ref":"lib","name":"library","components":[
	    {"type":"cryptographic\u002dasset","bom-ref":"alg","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
	    {"type":"cryptographic-asset","bom-ref":"key","cryptoProperties":{"relatedCryptoMaterialProperties":{"algorithmRef":"alg","value":"secret"}}}]},
	  {"type":"library","bom-ref":"dup"},{"type":"library","bom-ref":"dup"}],
	  "dependencies":[{"ref":"lib","dependsOn":["alg","alg"]},{"ref":"lib","dependsOn":["alg"]},
	  {"ref":"dup","dependsOn":["alg"]},{"ref":"missing","dependsOn":["alg"]},{"ref":"key","dependsOn":["alg"]}]}`
	assets, evidence, err := ExtractDocument(strings.NewReader(input))
	if err != nil || len(assets) != 2 || len(evidence.Endpoints) != 0 {
		t.Fatalf("assets %+v evidence %+v err %v", assets, evidence, err)
	}
	if got, want := assets[0].UsedByRefs, []string{"lib", "missing", "key"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("used by %v, want %v", got, want)
	}
	if got, want := assets[0].UsedByComponents, []ComponentRef{{Ref: "lib", Name: "library"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("resolved sources %v, want %v", got, want)
	}
	raw, err := json.Marshal(assets)
	if err != nil || strings.Contains(string(raw), "secret") {
		t.Fatalf("unsafe material: %s (%v)", raw, err)
	}
}

package cbom

import (
	"strings"
	"testing"
)

func TestSuiteIndicators(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","components":[
	  {"type":"cryptographic-asset","bom-ref":"classical","name":"ECDSA","cryptoProperties":{"assetType":"algorithm"}},
	  {"type":"cryptographic-asset","bom-ref":"pqc","name":"ML-KEM-768","cryptoProperties":{"assetType":"algorithm"}},
	  {"type":"cryptographic-asset","bom-ref":"hybrid","name":"X25519MLKEM768","cryptoProperties":{"assetType":"algorithm"}},
	  {"type":"cryptographic-asset","bom-ref":"malformed","name":"other","cryptoProperties":{"assetType":"algorithm","protocolProperties":{"cipherSuites":[{"name":"not a protocol","algorithms":["pqc"]}]}}},
	  {"type":"cryptographic-asset","bom-ref":"duplicate","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
	  {"type":"cryptographic-asset","bom-ref":"duplicate","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
	  {"type":"cryptographic-asset","bom-ref":"tls","name":"TLS","cryptoProperties":{"assetType":"protocol","protocolProperties":{"cipherSuites":[
	    {"name":"mixed","algorithms":["classical","pqc","missing","duplicate"]},
	    {"name":"explicit hybrid","algorithms":["hybrid"]},
	    {"name":"no references","algorithms":[]}
	  ]}}}
	]}`
	assets, err := Extract(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	suites := assets[len(assets)-1].SuiteIndicators
	if len(assets[3].SuiteIndicators) != 0 {
		t.Fatal("non-protocol asset acquired suite indicators")
	}
	if len(suites) != 3 || len(suites[0].Classes) != 2 || suites[0].Classes[0] != QuantumVulnerable || suites[0].Classes[1] != PostQuantum || suites[0].UnresolvedRefs != 2 {
		t.Fatalf("mixed suite: %+v", suites)
	}
	if len(suites[1].Classes) != 1 || suites[1].Classes[0] != Hybrid || len(suites[2].Classes) != 0 {
		t.Fatalf("hybrid or empty suite: %+v", suites)
	}
}

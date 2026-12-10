package cryptopolicy

import (
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
)

func TestCertificateSignatureReferencePolicy(t *testing.T) {
	policy, err := Parse([]byte(`{"rules":[{"id":"sha1","asset_type":"certificate","signature_algorithm":"SHA-1","action":"deny"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name, components, want string
	}{
		{"resolved", `{"type":"cryptographic-asset","bom-ref":"sig","name":"SHA-1","cryptoProperties":{"assetType":"algorithm"}},`, "violation"},
		{"missing", ``, "unknown"},
		{"ambiguous", `{"type":"cryptographic-asset","bom-ref":"sig","name":"SHA-1","cryptoProperties":{"assetType":"algorithm"}},{"type":"library","bom-ref":"sig","name":"duplicate"},`, "unknown"},
		{"not-algorithm", `{"type":"cryptographic-asset","bom-ref":"sig","name":"SHA-1","cryptoProperties":{"assetType":"certificate"}},`, "unknown"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assets, err := cbom.Extract(strings.NewReader(`{"bomFormat":"CycloneDX","components":[` + tt.components +
				`{"type":"cryptographic-asset","name":"certificate","cryptoProperties":{"assetType":"certificate","certificateProperties":{"signatureAlgorithmRef":"sig","notValidAfter":"2030-01-01T00:00:00Z"}}}]}`))
			if err != nil {
				t.Fatal(err)
			}
			got := policy.Evaluate(assets[len(assets)-1], "", "", "", "", now)
			if len(got) != 1 || got[0].Status != tt.want {
				t.Fatalf("findings: %+v", got)
			}
		})
	}
}

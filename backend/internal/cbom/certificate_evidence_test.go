package cbom

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCertificateEvidence(t *testing.T) {
	fingerprint := strings.Repeat("AB:", 31) + "AB"
	tests := []struct {
		name, props, serial, fingerprint string
	}{
		{"valid", `[{"name":"x509:serial-number","value":"00AB12"},{"name":"x509:sha256-fingerprint","value":"` + fingerprint + `"},{"name":"secret","value":"do-not-copy"}]`, "00AB12", fingerprint},
		{"plain fingerprint", `[{"name":"x509:sha256-fingerprint","value":"` + strings.Repeat("a", 64) + `"}]`, "", strings.Repeat("a", 64)},
		{"missing", `[]`, "", ""},
		{"duplicates", `[{"name":"x509:serial-number","value":"123"},{"name":"x509:serial-number","value":"123"},{"name":"x509:sha256-fingerprint","value":"` + fingerprint + `"},{"name":"x509:sha256-fingerprint","value":{}}]`, "", ""},
		{"invalid", `[{"name":"x509:serial-number","value":"` + strings.Repeat("a", 41) + `"},{"name":"x509:sha256-fingerprint","value":"` + strings.Repeat("Z:", 31) + `ZZ"}]`, "", ""},
		{"nonstrings", `[{"name":"x509:serial-number","value":{"secret":"no"}},{"name":"x509:sha256-fingerprint","value":123}]`, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := `{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","cryptoProperties":{"assetType":"certificate"},"properties":` + tt.props + `},{"type":"cryptographic-asset","cryptoProperties":{"assetType":"algorithm"},"properties":` + tt.props + `}]}`
			assets, err := Extract(strings.NewReader(input))
			if err != nil || len(assets) != 2 || assets[1].CertificateEvidence != nil {
				t.Fatalf("assets %+v, error %v", assets, err)
			}
			e := assets[0].CertificateEvidence
			if tt.serial == "" && tt.fingerprint == "" {
				if e != nil {
					t.Fatalf("unexpected evidence %+v", e)
				}
				return
			}
			if e == nil || e.SerialNumber != tt.serial || e.SHA256Fingerprint != tt.fingerprint {
				t.Fatalf("evidence %+v", e)
			}
			raw, err := json.Marshal(assets[0])
			if err != nil || strings.Contains(string(raw), "do-not-copy") {
				t.Fatalf("unsafe encoding: %s (%v)", raw, err)
			}
			var stored Asset
			if err := json.Unmarshal(raw, &stored); err != nil || stored.CertificateEvidence == nil || *stored.CertificateEvidence != *e {
				t.Fatalf("read: %+v %v", stored.CertificateEvidence, err)
			}
		})
	}
}

func TestStoredCertificateEvidenceValidation(t *testing.T) {
	var asset Asset
	raw := `{"certificate_evidence":{"serial_number":"<private>","sha256_fingerprint":"` + strings.Repeat("a", 65) + `","secret":"do-not-copy"}}`
	if err := json.Unmarshal([]byte(raw), &asset); err != nil {
		t.Fatal(err)
	}
	if asset.CertificateEvidence == nil || *asset.CertificateEvidence != (CertificateEvidence{}) {
		t.Fatalf("unvalidated stored evidence: %+v", asset.CertificateEvidence)
	}
}

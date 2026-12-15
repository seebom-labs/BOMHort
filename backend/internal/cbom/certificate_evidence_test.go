package cbom

import (
	"encoding/json"
	"reflect"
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

func TestSchemaCertificateEvidence(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	tests := []struct {
		name, certificate, properties string
		want                          *CertificateEvidence
	}{
		{"schema only", `{"serialNumber":"00ab","fingerprint":{"alg":"SHA-256","content":"` + hash + `","secret":"private"}}`, `[]`, &CertificateEvidence{SchemaSerialNumber: "00ab", SchemaFingerprint: &CertificateFingerprint{"SHA-256", hash}}},
		{"schema serial and malformed extensions", `{"serialNumber":"AB"}`, `[{"name":"x509:serial-number","value":"CD"},5]`, &CertificateEvidence{SchemaSerialNumber: "AB"}},
		{"both conflict", `{"serialNumber":"A1","fingerprint":{"alg":"SHA-256","content":"` + hash + `"}}`, `[{"name":"x509:serial-number","value":"B2"},{"name":"x509:sha256-fingerprint","value":"` + hash + `"}]`, &CertificateEvidence{SerialNumber: "B2", SHA256Fingerprint: hash, SchemaSerialNumber: "A1", SchemaFingerprint: &CertificateFingerprint{"SHA-256", hash}}},
		{"other algorithm", `{"fingerprint":{"alg":"SHA-384","content":"` + strings.Repeat("a", 96) + `"}}`, `[]`, &CertificateEvidence{SchemaFingerprint: &CertificateFingerprint{"SHA-384", strings.Repeat("a", 96)}}},
		{"duplicates", `{"serialNumber":"AB","serialNumber":"CD","fingerprint":{"alg":"SHA-256","alg":"SHA-256","content":"` + hash + `"}}`, `[]`, nil},
		{"duplicate fingerprint", `{"fingerprint":{"alg":"SHA-256","content":"` + hash + `"},"fingerprint":{}}`, `[]`, nil},
		{"invalid values", `{"serialNumber":{"private":"secret"},"fingerprint":{"alg":"SHA-1","content":"` + hash + `"}}`, `[]`, nil},
		{"unknown algorithm", `{"fingerprint":{"alg":"secret","content":"` + hash + `"}}`, `[]`, nil},
		{"bad content", `{"fingerprint":{"alg":"SHA-256","content":"` + strings.Repeat("Z", 64) + `"}}`, `[]`, nil},
		{"non-object fingerprint", `{"fingerprint":"` + hash + `"}`, `[]`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := `{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","cryptoProperties":{"assetType":"certificate","certificateProperties":` + tt.certificate + `},"properties":` + tt.properties + `}]}`
			assets, err := Extract(strings.NewReader(input))
			if err != nil || len(assets) != 1 || !reflect.DeepEqual(assets[0].CertificateEvidence, tt.want) {
				t.Fatalf("assets %+v, error %v, want %+v", assets, err, tt.want)
			}
			raw, err := json.Marshal(assets[0])
			if err != nil || strings.Contains(string(raw), "private") || strings.Contains(string(raw), `"secret"`) {
				t.Fatalf("unsafe encoding: %s (%v)", raw, err)
			}
			var snapshot Asset
			if err := json.Unmarshal(raw, &snapshot); err != nil || !reflect.DeepEqual(snapshot.CertificateEvidence, tt.want) {
				t.Fatalf("snapshot: %+v, %v", snapshot.CertificateEvidence, err)
			}
		})
	}
}

func TestSchemaEvidenceOnlyForCertificates(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","cryptoProperties":{"assetType":"algorithm","certificateProperties":{"serialNumber":"AB"}}}]}`
	assets, err := Extract(strings.NewReader(input))
	if err != nil || len(assets) != 1 || assets[0].CertificateEvidence != nil {
		t.Fatalf("assets %+v, error %v", assets, err)
	}
	raw, err := json.Marshal(assets[0])
	if err != nil || strings.Contains(string(raw), "serialNumber") {
		t.Fatalf("unsafe encoding: %s (%v)", raw, err)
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

func TestStoredSchemaEvidenceValidation(t *testing.T) {
	for _, raw := range []string{
		`{"schema_serial_number":"<secret>","schema_fingerprint":{"alg":"SHA-256","content":"` + strings.Repeat("a", 65) + `","secret":"private"}}`,
		`{"schema_serial_number":"AB","schema_serial_number":"CD","schema_fingerprint":{"alg":"SHA-256","content":"` + strings.Repeat("a", 64) + `","content":"` + strings.Repeat("b", 64) + `"}}`,
	} {
		var evidence CertificateEvidence
		if err := json.Unmarshal([]byte(raw), &evidence); err != nil || evidence != (CertificateEvidence{}) {
			t.Fatalf("unvalidated snapshot evidence: %+v, %v", evidence, err)
		}
	}
}

func TestStoredCertificateEvidenceNullDoesNotReusePriorField(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	tests := []struct {
		name, raw string
		want      CertificateEvidence
	}{
		{
			name: "null schema_serial_number after serial_number",
			raw:  `{"serial_number":"AB12","schema_serial_number":null}`,
			want: CertificateEvidence{SerialNumber: "AB12"},
		},
		{
			name: "null schema_serial_number after invalid short fingerprint",
			raw:  `{"sha256_fingerprint":"DEADBEEF","schema_serial_number":null}`,
			want: CertificateEvidence{},
		},
		{
			name: "null serial_number preserves valid sha256_fingerprint",
			raw:  `{"serial_number":null,"sha256_fingerprint":"` + hash + `","schema_serial_number":null}`,
			want: CertificateEvidence{SHA256Fingerprint: hash},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got CertificateEvidence
			if err := json.Unmarshal([]byte(tt.raw), &got); err != nil {
				t.Fatalf("unmarshal %s: %v", tt.name, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("%s: got %+v, want %+v", tt.name, got, tt.want)
			}
		})
	}
}

package cryptopolicy

import (
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
)

func TestParseRejectsInvalidPolicy(t *testing.T) {
	for _, input := range []string{
		`null`, `{}`, `{"rules":[],"typo":1}`, `{"rules":[]} true`,
		`{"rules":[{"id":"x","asset_type":"algorithm","action":"allow"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","name":"RSA","action":"allow"},{"id":"x","asset_type":"algorithm","name":"RSA","action":"deny"}]}`,
		`{"rules":[{"id":"x","asset_type":"certificate","curve":"P-256","action":"allow"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","min_size":1,"action":"allow"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","parameter_set_below":0,"action":"deny"}]}`,
		`{"rules":[{"id":"x","asset_type":"protocol","parameter_set_below":2048,"action":"deny"}]}`,
		`{"rules":[{"id":"x","asset_type":"protocol","version_below":"1.2-rc","action":"deny"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","version_below":"1.2","action":"deny"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","name":"RSA","action":"warning","sunset":"2030-01-01T00:00:00Z"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","expires_within_days":30,"action":"deny"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","signature_algorithm":"SHA-1","action":"deny"}]}`,
		`{"rules":[{"id":"x","asset_type":"certificate","expires_within_days":36501,"action":"deny"}]}`,
		`{"rules":[{"id":"x","asset_type":"related-crypto-material","min_size":256,"max_size":128,"action":"allow"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","name":"RSA","action":"deny","ACTION":"allow"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","name":"RSA","action":"deny"}],"exceptions":[{"rule_id":"x","project":"p","reason":"test"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","name":"RSA","action":"deny"}],"exceptions":[{"rule_id":"x","project":"p","reason":"test","expires":"2030-01-01T00:00:00Z"}]}`,
	} {
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
}

func TestEvaluateAtQueryTime(t *testing.T) {
	p, err := Parse([]byte(`{
	  "rules":[
	    {"id":"rsa","asset_type":"algorithm","name":"RSA","action":"allow","sunset":"2026-01-01T00:00:00Z"},
	    {"id":"rsa-mode","asset_type":"algorithm","name":"RSA","mode":"bad","action":"deny"}
	  ],
	  "exceptions":[{"rule_id":"rsa","project":"p","cluster":"prod","namespace":"ns","sbom_id":"doc","reason":"migration","expires":"2026-02-01T00:00:00Z"}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	asset := cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Mode: "bad"}}}
	tests := []struct {
		when, project, id, first string
	}{
		{"2025-12-31T23:59:59Z", "p", "doc", "allowed"},
		{"2026-01-01T00:00:00Z", "p", "doc", "exception"},
		{"2026-01-02T00:00:00Z", "p", "other", "violation"},
		{"2026-01-02T00:00:00Z", "other", "doc", "violation"},
		{"2026-02-01T00:00:00Z", "p", "doc", "violation"},
	}
	for _, tt := range tests {
		now, _ := time.Parse(time.RFC3339, tt.when)
		got := p.Evaluate(asset, tt.project, "prod", "ns", tt.id, now)
		if len(got) != 2 || got[0].Status != tt.first || got[1].Status != "violation" {
			t.Errorf("%s/%s/%s: %+v", tt.when, tt.project, tt.id, got)
		}
	}
	if got := p.Evaluate(asset, "p", "prod", "other", "doc", time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)); got[0].Status != "violation" {
		t.Fatalf("exception crossed ownership boundary: %+v", got)
	}
	if got := p.Evaluate(cbom.Asset{Name: "other"}, "p", "prod", "ns", "doc", time.Now()); len(got) != 1 || got[0].Status != "unknown" {
		t.Fatalf("unmatched: %+v", got)
	}
}

func TestCertificateExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ expiry, status string }{
		{"", "unknown"}, {"bad", "unknown"},
		{"2026-01-01T00:00:00Z", "violation"},
		{"2026-01-02T00:00:00Z", "unknown"},
	} {
		a := cbom.Asset{Properties: cbom.CryptoProperties{AssetType: "certificate", Certificate: &cbom.CertificateProperties{NotValidAfter: tc.expiry}}}
		got := (*Policy)(nil).Evaluate(a, "", "", "", "", now)
		if len(got) != 1 || got[0].Status != tc.status {
			t.Errorf("%s: %+v", tc.expiry, got)
		}

		if tc.expiry == "bad" && !strings.Contains(got[0].Reason, "invalid") {
			t.Errorf("missing reason: %+v", got)
		}
	}

}

func TestMaterialSizePolicy(t *testing.T) {
	p, err := Parse([]byte(`{"rules":[{"id":"small","asset_type":"related-crypto-material","material_type":"public-key","max_size":2047,"action":"deny"}]}`))
	if err != nil {
		t.Fatal(err)
	}

	size := 1024
	a := cbom.Asset{Properties: cbom.CryptoProperties{AssetType: "related-crypto-material", RelatedMaterial: &cbom.MaterialProperties{Type: "public-key", Size: &size}}}
	if got := p.Evaluate(a, "", "", "", "", time.Now()); got[0].Status != "violation" {
		t.Fatalf("small key: %+v", got)
	}
	a.Properties.RelatedMaterial.Size = nil
	if got := p.Evaluate(a, "", "", "", "", time.Now()); got[0].Status != "unknown" {
		t.Fatalf("missing size: %+v", got)
	}
}

func TestNumericParametersAndExpiryWindow(t *testing.T) {
	p, err := Parse([]byte(`{"rules":[
	  {"id":"rsa-small","asset_type":"algorithm","name":"RSA","parameter_set_below":2048,"action":"deny"},
	  {"id":"expiry","asset_type":"certificate","expires_within_days":30,"action":"deny"}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ size, status string }{
		{"1024", "violation"}, {"2048", "unknown"}, {"", "unknown"}, {"rsa-1024", "unknown"}, {"0", "unknown"},
	} {
		a := cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm",
			Algorithm: &cbom.AlgorithmProperties{ParameterSetIdentifier: tc.size}}}
		if got := p.Evaluate(a, "", "", "", "", now); got[0].Status != tc.status {
			t.Errorf("size %q: %+v", tc.size, got)
		}
	}
	for _, tc := range []struct{ expiry, status string }{
		{"2026-01-31T00:00:00Z", "violation"},
		{"2026-01-31T00:00:01Z", "unknown"},
		{"invalid", "unknown"},
	} {
		a := cbom.Asset{Properties: cbom.CryptoProperties{AssetType: "certificate",
			Certificate: &cbom.CertificateProperties{NotValidAfter: tc.expiry}}}
		if got := p.Evaluate(a, "", "", "", "", now); got[0].Status != tc.status {
			t.Errorf("expiry %q: %+v", tc.expiry, got)
		}
	}
}

func TestProtocolVersionThreshold(t *testing.T) {
	p, err := Parse([]byte(`{"rules":[{"id":"old-tls","asset_type":"protocol","protocol_type":"tls","version_below":"1.2","action":"deny"}]}`))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ version, status string }{
		{"1.0", "violation"}, {"1.1", "violation"}, {"1.2", "unknown"},
		{"1.2.0", "unknown"}, {"1.10", "unknown"}, {"TLS 1.0", "unknown"},
		{"1..0", "unknown"}, {"", "unknown"},
	} {
		a := cbom.Asset{Properties: cbom.CryptoProperties{AssetType: "protocol",
			Protocol: &cbom.ProtocolProperties{Type: "tls", Version: tc.version}}}
		if got := p.Evaluate(a, "", "", "", "", time.Now()); got[0].Status != tc.status {
			t.Errorf("%q: %+v", tc.version, got)
		}
	}
}

func TestWarningAndDeprecation(t *testing.T) {
	p, err := Parse([]byte(`{"rules":[
	  {"id":"legacy","asset_type":"algorithm","name":"RSA","action":"deprecated","sunset":"2030-01-01T00:00:00Z"},
	  {"id":"advisory","asset_type":"algorithm","name":"RSA","action":"warning"}
	],"exceptions":[{"rule_id":"advisory","project":"p","cluster":"","namespace":"","reason":"reviewed","expires":"2030-01-01T00:00:00Z"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	asset := cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm"}}
	for _, tt := range []struct {
		date, project, first, second string
	}{
		{"2029-12-31T23:59:59Z", "p", "deprecated", "exception"},
		{"2029-12-31T23:59:59Z", "other", "deprecated", "warning"},
		{"2030-01-01T00:00:00Z", "p", "violation", "warning"},
	} {
		now, err := time.Parse(time.RFC3339, tt.date)
		if err != nil {
			t.Fatal(err)
		}
		got := p.Evaluate(asset, tt.project, "", "", "", now)
		if len(got) != 2 || got[0].Status != tt.first || got[0].Sunset != "2030-01-01T00:00:00Z" || got[1].Status != tt.second {
			t.Errorf("%s: %+v", tt.date, got)
		}
	}
}

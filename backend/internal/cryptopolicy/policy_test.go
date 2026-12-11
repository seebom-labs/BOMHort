package cryptopolicy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
)

func TestParseRejectsInvalidPolicy(t *testing.T) {
	for _, input := range []string{
		`null`, `{}`, `{"rules":[],"typo":1}`, `{"rules":[]} true`, `{"ruleſ":[]}`,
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
		`{"rules":[{"id":"x","asset_type":"algorithm","name":"RSA","action":"unknown"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","name":"RSA","action":"deny","ACTION":"allow"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","name":"RSA","action":"deny"}],"exceptions":[{"rule_id":"x","project":"p","reason":"test"}]}`,
		`{"rules":[{"id":"x","asset_type":"algorithm","name":"RSA","action":"deny"}],"exceptions":[{"rule_id":"x","project":"p","reason":"test","expires":"2030-01-01T00:00:00Z"}]}`,
	} {
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
}

func TestCurveSelectorsCycloneDX17(t *testing.T) {
	tests := []struct {
		name, legacy, elliptic, selector, action, mode, want string
	}{
		{"legacy matching", "P-256", "", "P-256", "deny", "", "violation"},
		{"legacy mismatch", "P-384", "", "P-256", "deny", "", ""},
		{"1.7 matching", "", "nist/P-256", "nist/P-256", "deny", "", "violation"},
		{"1.7 matching allow", "", "nist/P-256", "nist/P-256", "allow", "", "allowed"},
		{"1.7 mismatch", "", "nist/P-384", "nist/P-256", "deny", "", ""},
		{"unqualified selector", "", "nist/P-256", "P-256", "deny", "", "unknown"},
		{"unqualified selector other curve", "", "nist/P-384", "P-256", "deny", "", ""},
		{"qualified selector legacy curve", "P-256", "", "nist/P-256", "deny", "", "unknown"},
		{"qualified selector 1.7 unqualified curve", "", "P-256", "nist/P-256", "deny", "", "unknown"},
		{"qualified selector same unqualified fields", "P-256", "P-256", "nist/P-256", "deny", "", "unknown"},
		{"qualified selector legacy other curve", "P-384", "", "nist/P-256", "deny", "", ""},
		{"qualified selector 1.7 other curve", "", "P-384", "nist/P-256", "deny", "", ""},
		{"qualified selector same other fields", "P-384", "P-384", "nist/P-256", "deny", "", ""},
		{"different namespace same suffix", "", "other/P-256", "nist/P-256", "deny", "", "unknown"},
		{"different namespace and suffix", "", "other/P-384", "nist/P-256", "deny", "", ""},
		{"matching fields", "nist/P-256", "nist/P-256", "nist/P-256", "deny", "", "violation"},
		{"matching fields nonmatch", "nist/P-384", "nist/P-384", "nist/P-256", "deny", "", ""},
		{"missing fields", "", "", "P-256", "deny", "", "unknown"},
		{"conflict legacy matches", "P-256", "nist/P-384", "P-256", "deny", "", "unknown"},
		{"conflict current matches", "P-384", "nist/P-256", "nist/P-256", "deny", "", "unknown"},
		{"conflict neither matches", "P-384", "nist/P-521", "P-256", "deny", "", "unknown"},
		{"conflict qualified names", "P-256", "nist/P-256", "P-256", "deny", "", "unknown"},
		{"conflict allow", "P-384", "nist/P-521", "P-256", "allow", "", "unknown"},
		{"conflict known mismatch", "P-384", "nist/P-521", "P-256", "deny", "different", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Run through extraction and the JSON round trip used by stored assets.
			input := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
				{"type":"cryptographic-asset","name":"ECDSA","cryptoProperties":{"assetType":"algorithm",
				"algorithmProperties":{"curve":%q,"ellipticCurve":%q,"mode":%q}}}]}`, tt.legacy, tt.elliptic, tt.mode)
			assets, err := cbom.Extract(strings.NewReader(input))
			if err != nil || len(assets) != 1 {
				t.Fatalf("extract: %v, assets: %+v", err, assets)
			}
			data, err := json.Marshal(assets[0])
			if err != nil {
				t.Fatal(err)
			}
			var asset cbom.Asset
			if err := json.Unmarshal(data, &asset); err != nil {
				t.Fatal(err)
			}
			mode := ""
			if tt.mode != "" {
				mode = `,"mode":"required"`
			}
			policy, err := Parse([]byte(fmt.Sprintf(`{"rules":[
				{"id":"broad","asset_type":"algorithm","name":"ECDSA","action":"allow"},
				{"id":"curve","asset_type":"algorithm","curve":%q%s,"action":%q}]}`, tt.selector, mode, tt.action)))
			if err != nil {
				t.Fatal(err)
			}
			got := policy.Evaluate(asset, "", "", "", "", time.Now())
			if len(got) == 0 || got[0].RuleID != "broad" || got[0].Status != "allowed" {
				t.Fatalf("broad allow: %+v", got)
			}
			if tt.want == "" {
				if len(got) != 1 {
					t.Fatalf("unexpected curve finding: %+v", got)
				}
			} else if len(got) != 2 || got[1].RuleID != "curve" || got[1].Status != tt.want || (tt.want == "unknown" && got[1].Reason == "") {
				t.Fatalf("curve finding: %+v, want %s", got, tt.want)
			}
		})
	}
}

func TestConflictingCurvesWithMultipleRules(t *testing.T) {
	policy, err := Parse([]byte(`{"rules":[
		{"id":"broad","asset_type":"algorithm","name":"ECDSA","action":"allow"},
		{"id":"legacy","asset_type":"algorithm","curve":"P-256","action":"deny"},
		{"id":"current","asset_type":"algorithm","curve":"nist/P-384","action":"deny"}
	],"exceptions":[{"rule_id":"legacy","project":"p","cluster":"","namespace":"","reason":"reviewed","expires":"2030-01-01T00:00:00Z"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	asset := cbom.Asset{Name: "ECDSA", Properties: cbom.CryptoProperties{
		AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "P-256", EllipticCurve: "nist/P-384"},
	}}
	got := policy.Evaluate(asset, "p", "", "", "", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if len(got) != 3 || got[0].Status != "allowed" || got[1].RuleID != "legacy" || got[1].Status != "unknown" ||
		got[2].RuleID != "current" || got[2].Status != "unknown" {
		t.Fatalf("findings: %+v", got)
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
	for _, scope := range [][2]string{{"dev", "ns"}, {"prod", "other"}, {"ns", "prod"}} {
		got := p.Evaluate(asset, "p", scope[0], scope[1], "doc", time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))
		if got[0].Status != "violation" {
			t.Errorf("exception crossed cluster/namespace boundary %v: %+v", scope, got)
		}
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

func TestMissingRestrictiveSelectorsDoNotApprove(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	zero, negative, small, large := 0, -1, 1024, 4096
	tests := []struct {
		name, assetType, selector, action string
		asset                             cbom.Asset
		unknown                           bool
	}{
		{"missing numeric parameter", "algorithm", `"parameter_set_below":2048`, "deny", cbom.Asset{Name: "RSA"}, true},
		{"named parameter", "algorithm", `"parameter_set_below":2048`, "warning", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{Algorithm: &cbom.AlgorithmProperties{ParameterSetIdentifier: "rsa-1024"}}}, true},
		{"zero parameter", "algorithm", `"parameter_set_below":2048`, "deny", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{Algorithm: &cbom.AlgorithmProperties{ParameterSetIdentifier: "0"}}}, true},
		{"large parameter", "algorithm", `"parameter_set_below":2048`, "deny", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{Algorithm: &cbom.AlgorithmProperties{ParameterSetIdentifier: "2048"}}}, false},
		{"missing version", "protocol", `"version_below":"1.2"`, "deny", cbom.Asset{Name: "RSA"}, true},
		{"nonnumeric version", "protocol", `"version_below":"1.2"`, "deprecated", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{Protocol: &cbom.ProtocolProperties{Version: "TLS 1.0"}}}, true},
		{"safe version", "protocol", `"version_below":"1.2"`, "deny", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{Protocol: &cbom.ProtocolProperties{Version: "1.2"}}}, false},
		{"missing material size", "related-crypto-material", `"min_size":2048`, "deny", cbom.Asset{Name: "RSA"}, true},
		{"zero material size", "related-crypto-material", `"max_size":2047`, "deny", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{RelatedMaterial: &cbom.MaterialProperties{Size: &zero}}}, true},
		{"negative material size", "related-crypto-material", `"max_size":2047`, "deny", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{RelatedMaterial: &cbom.MaterialProperties{Size: &negative}}}, true},
		{"outside minimum bound", "related-crypto-material", `"min_size":2048`, "deny", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{RelatedMaterial: &cbom.MaterialProperties{Size: &small}}}, false},
		{"outside maximum bound", "related-crypto-material", `"max_size":2047`, "deny", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{RelatedMaterial: &cbom.MaterialProperties{Size: &large}}}, false},
		{"missing primitive", "algorithm", `"primitive":"signature"`, "deny", cbom.Asset{Name: "RSA"}, true},
		{"missing parameter", "algorithm", `"parameter_set":"2048"`, "deny", cbom.Asset{Name: "RSA"}, true},
		{"missing curve", "algorithm", `"curve":"P-256"`, "deny", cbom.Asset{Name: "RSA"}, true},
		{"missing mode", "algorithm", `"mode":"bad"`, "deny", cbom.Asset{Name: "RSA"}, true},
		{"missing protocol type", "protocol", `"protocol_type":"tls"`, "deny", cbom.Asset{Name: "RSA"}, true},
		{"missing exact version", "protocol", `"version":"1.0"`, "deny", cbom.Asset{Name: "RSA"}, true},
		{"missing material type", "related-crypto-material", `"material_type":"public-key"`, "deny", cbom.Asset{Name: "RSA"}, true},
		{"missing signature", "certificate", `"signature_algorithm":"SHA-1"`, "deny", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{Certificate: &cbom.CertificateProperties{NotValidAfter: "2030-01-01T00:00:00Z"}}}, true},
		{"missing expiry", "certificate", `"expires_within_days":30`, "deny", cbom.Asset{Name: "RSA"}, true},
		{"invalid expiry", "certificate", `"expires_within_days":30`, "deny", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{Certificate: &cbom.CertificateProperties{NotValidAfter: "bad"}}}, true},
		{"known mismatch dominates missing", "algorithm", `"primitive":"signature","mode":"bad"`, "deny", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{Algorithm: &cbom.AlgorithmProperties{Mode: "good"}}}, false},
		{"unknown allow is not restrictive", "algorithm", `"mode":"bad"`, "allow", cbom.Asset{Name: "RSA"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.asset.Properties.AssetType = tt.assetType
			input := `{"rules":[{"id":"broad","asset_type":"` + tt.assetType + `","name":"RSA","action":"allow"},` +
				`{"id":"specific","asset_type":"` + tt.assetType + `","name":"RSA",` + tt.selector + `,"action":"` + tt.action + `"}],` +
				`"exceptions":[{"rule_id":"specific","project":"p","cluster":"","namespace":"","reason":"reviewed","expires":"2030-01-01T00:00:00Z"}]}`
			p, err := Parse([]byte(input))
			if err != nil {
				t.Fatal(err)
			}
			findings := p.Evaluate(tt.asset, "p", "", "", "", now)
			if len(findings) == 0 || findings[0].Status != "allowed" {
				t.Fatalf("broad rule: %+v", findings)
			}
			found := false
			for _, finding := range findings {
				if finding.RuleID == "specific" {
					found = finding.Status == "unknown" && finding.Reason != ""
				}
			}
			if found != tt.unknown {
				t.Fatalf("specific unknown = %v, want %v: %+v", found, tt.unknown, findings)
			}
		})
	}
}

func TestUnknownSelectorOnExpiredAllow(t *testing.T) {
	p, err := Parse([]byte(`{"rules":[
			{"id":"broad","asset_type":"algorithm","name":"RSA","action":"allow"},
			{"id":"sunset","asset_type":"algorithm","name":"RSA","mode":"bad","action":"allow","sunset":"2026-01-01T00:00:00Z"}
		]}`))
	if err != nil {
		t.Fatal(err)
	}
	asset := cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm"}}
	for _, tt := range []struct {
		now  time.Time
		want int
	}{
		{time.Date(2025, 12, 31, 0, 0, 0, 0, time.UTC), 1},
		{time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), 2},
	} {
		got := p.Evaluate(asset, "", "", "", "", tt.now)
		if len(got) != tt.want || (tt.want == 2 && (got[1].Status != "unknown" || got[1].RuleID != "sunset")) {
			t.Errorf("%s: %+v", tt.now, got)
		}
	}
}

func TestMissingNameAndAssetType(t *testing.T) {
	p, err := Parse([]byte(`{"rules":[
		{"id":"broad","asset_type":"algorithm","primitive":"signature","action":"allow"},
		{"id":"restricted","asset_type":"algorithm","name":"RSA","primitive":"signature","action":"deny"}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	asset := cbom.Asset{Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Primitive: "signature"}}}
	got := p.Evaluate(asset, "", "", "", "", time.Now())
	if len(got) != 2 || got[0].Status != "allowed" || got[1].Status != "unknown" || got[1].RuleID != "restricted" {
		t.Fatalf("missing name: %+v", got)
	}
	asset.Name = "RSA"
	asset.Properties.AssetType = ""
	got = p.Evaluate(asset, "", "", "", "", time.Now())
	if len(got) != 1 || got[0].Status != "unknown" || got[0].RuleID != "restricted" {
		t.Fatalf("missing asset type: %+v", got)
	}
}

func TestThresholdsAlongsideBroadAllow(t *testing.T) {
	now := time.Now()
	small, boundary := 2047, 2048
	for _, tt := range []struct {
		name, assetType, selector string
		asset                     cbom.Asset
		want                      string
	}{
		{"small parameter", "algorithm", `"parameter_set_below":2048`, cbom.Asset{Properties: cbom.CryptoProperties{Algorithm: &cbom.AlgorithmProperties{ParameterSetIdentifier: "2047"}}}, "violation"},
		{"parameter boundary", "algorithm", `"parameter_set_below":2048`, cbom.Asset{Properties: cbom.CryptoProperties{Algorithm: &cbom.AlgorithmProperties{ParameterSetIdentifier: "2048"}}}, ""},
		{"old version", "protocol", `"version_below":"1.2"`, cbom.Asset{Properties: cbom.CryptoProperties{Protocol: &cbom.ProtocolProperties{Version: "1.1"}}}, "violation"},
		{"version boundary", "protocol", `"version_below":"1.2"`, cbom.Asset{Properties: cbom.CryptoProperties{Protocol: &cbom.ProtocolProperties{Version: "1.2.0"}}}, ""},
		{"small material", "related-crypto-material", `"max_size":2047`, cbom.Asset{Properties: cbom.CryptoProperties{RelatedMaterial: &cbom.MaterialProperties{Size: &small}}}, "violation"},
		{"material boundary", "related-crypto-material", `"max_size":2047`, cbom.Asset{Properties: cbom.CryptoProperties{RelatedMaterial: &cbom.MaterialProperties{Size: &boundary}}}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.asset.Name, tt.asset.Properties.AssetType = "asset", tt.assetType
			p, err := Parse([]byte(`{"rules":[{"id":"broad","asset_type":"` + tt.assetType + `","name":"asset","action":"allow"},` +
				`{"id":"restricted","asset_type":"` + tt.assetType + `",` + tt.selector + `,"action":"deny"}]}`))
			if err != nil {
				t.Fatal(err)
			}
			got := p.Evaluate(tt.asset, "", "", "", "", now)
			if got[0].Status != "allowed" || (tt.want == "" && len(got) != 1) ||
				(tt.want != "" && (len(got) != 2 || got[1].Status != tt.want)) {
				t.Fatalf("findings: %+v", got)
			}
		})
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

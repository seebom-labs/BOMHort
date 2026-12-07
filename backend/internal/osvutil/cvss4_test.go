package osvutil

import (
	"math"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

func TestComputeCVSSv4BaseScore(t *testing.T) {
	tests := []struct {
		name     string
		vector   string
		expected float64
	}{
		{"max critical", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0},
		{"vulnerable only critical", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3},
		{"zero impact", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0},
		{"medium PR:H", "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", 5.1},
		{"local critical", "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.6},
		{"adjacent mixed", "CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:H/SI:L/SA:N", 5.8},
		{"physical low", "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N", 1.0},
		{"passive UI medium", "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 6.0},
		{"subsequent only", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:H", 6.5},
		{"local active UI", "CVSS:4.0/AV:L/AC:H/AT:N/PR:L/UI:A/VC:H/VI:L/VA:H/SC:L/SI:H/SA:L", 5.9},
		{"medium UI:P", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:L/SI:L/SA:N", 5.3},
		{"high complexity critical", "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", 9.1},
		{"threat E:U", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U", 9.1},
		{"threat + env requirements", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P/CR:M/IR:M/AR:L", 8.0},
		{"safety impact", "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/MSI:S/MSA:S", 8.2},
		{"physical max", "CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 8.6},
		{"active UI high", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:H/SC:L/SI:N/SA:L", 7.0},
		{"local passive", "CVSS:4.0/AV:L/AC:L/AT:P/PR:H/UI:P/VC:H/VI:N/VA:H/SC:N/SI:H/SA:N", 5.7},
		{"confidentiality only critical", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N", 9.2},
		{"adjacent integrity + availability", "CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:L/SA:H", 7.0},
		{"ieee754 halfway rounding", "CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:A/VC:N/VI:H/VA:L/SC:N/SI:N/SA:N", 5.7},
		{"trailing slash accepted", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/", 9.3},
		{"malformed", "CVSS:4.0/AV:N/AC:L", -1},
		{"invalid metric value", "CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", -1},
		{"wrong prefix", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := computeCVSSv4BaseScore(tt.vector)
			if tt.expected < 0 {
				if got >= 0 {
					t.Errorf("computeCVSSv4BaseScore(%q) = %v, want < 0", tt.vector, got)
				}
				return
			}
			if math.Abs(got-tt.expected) > 1e-6 {
				t.Errorf("computeCVSSv4BaseScore(%q) = %v, want %v", tt.vector, got, tt.expected)
			}
		})
	}
}

func TestExtractCVSS(t *testing.T) {
	v30 := "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
	v31 := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	v40 := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"

	tests := []struct {
		name        string
		entry       osv.VulnEntry
		wantScore   float64
		wantVector  string
		wantVersion string
		wantSev     string
	}{
		{
			name:        "empty entry",
			entry:       osv.VulnEntry{},
			wantScore:   0,
			wantVector:  "",
			wantVersion: "",
			wantSev:     "LOW",
		},
		{
			name: "prefers v4 over v3.1 and v3.0",
			entry: osv.VulnEntry{
				Severity: []osv.Severity{
					{Type: "CVSS_V3", Score: v30},
					{Type: "CVSS_V3", Score: v31},
					{Type: "CVSS_V4", Score: v40},
				},
			},
			wantScore:   9.3,
			wantVector:  v40,
			wantVersion: "4.0",
			wantSev:     "CRITICAL",
		},
		{
			name: "prefers v3.1 over v3.0",
			entry: osv.VulnEntry{
				Severity: []osv.Severity{
					{Type: "CVSS_V3", Score: v30},
					{Type: "CVSS_V3", Score: v31},
				},
			},
			wantScore:   9.8,
			wantVector:  v31,
			wantVersion: "3.1",
			wantSev:     "CRITICAL",
		},
		{
			name: "skips malformed v4 and falls back to valid v3.1",
			entry: osv.VulnEntry{
				Severity: []osv.Severity{
					{Type: "CVSS_V4", Score: "CVSS:4.0/BAD"},
					{Type: "CVSS_V3", Score: v31},
				},
			},
			wantScore:   9.8,
			wantVector:  v31,
			wantVersion: "3.1",
			wantSev:     "CRITICAL",
		},
		{
			name: "numeric CVSS_V4",
			entry: osv.VulnEntry{
				Severity: []osv.Severity{
					{Type: "CVSS_V4", Score: "8.7"},
				},
			},
			wantScore:   8.7,
			wantVector:  "",
			wantVersion: "4.0",
			wantSev:     "HIGH",
		},
		{
			name: "numeric CVSS_V3",
			entry: osv.VulnEntry{
				Severity: []osv.Severity{
					{Type: "CVSS_V3", Score: "5.3"},
				},
			},
			wantScore:   5.3,
			wantVector:  "",
			wantVersion: "",
			wantSev:     "MEDIUM",
		},
		{
			name: "trailing slash on v4 vector is accepted and trimmed",
			entry: osv.VulnEntry{
				Severity: []osv.Severity{
					{Type: "CVSS_V4", Score: v40 + "/"},
				},
			},
			wantScore:   9.3,
			wantVector:  v40,
			wantVersion: "4.0",
			wantSev:     "CRITICAL",
		},
		{
			name: "zero score vector preserves vector and version and maps to LOW",
			entry: osv.VulnEntry{
				Severity: []osv.Severity{
					{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"},
				},
				DatabaseSpecific: map[string]interface{}{"severity": "HIGH"},
			},
			wantScore:   0.0,
			wantVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
			wantVersion: "3.1",
			wantSev:     "LOW",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score, vec, ver := ExtractCVSS(tt.entry)
			if math.Abs(score-tt.wantScore) > 1e-6 || vec != tt.wantVector || ver != tt.wantVersion {
				t.Errorf("ExtractCVSS() = (%v, %q, %q), want (%v, %q, %q)",
					score, vec, ver, tt.wantScore, tt.wantVector, tt.wantVersion)
			}
			if sev := ClassifySeverity(tt.entry); sev != tt.wantSev {
				t.Errorf("ClassifySeverity() = %q, want %q", sev, tt.wantSev)
			}
		})
	}
}

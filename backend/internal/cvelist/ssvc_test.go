package cvelist

import "testing"

func TestSSVCDecision(t *testing.T) {
	// Exhaustive verification of all 12 combinations under CISA Coordinator
	// v2.0.3 (MWI = Medium baseline).
	cases := []struct {
		exp  string
		auto string
		ti   string
		want string
	}{
		{"active", "yes", "total", "Act"},
		{"active", "yes", "partial", "Attend"},
		{"active", "no", "total", "Attend"},
		{"active", "no", "partial", "Track"},
		{"poc", "yes", "total", "Track*"},
		{"poc", "yes", "partial", "Track"},
		{"poc", "no", "total", "Track*"},
		{"poc", "no", "partial", "Track"},
		{"none", "yes", "total", "Track"},
		{"none", "yes", "partial", "Track"},
		{"none", "no", "total", "Track"},
		{"none", "no", "partial", "Track"},

		// Normalization variants
		{"Active", "YES", "Total", "Act"},
		{"Public PoC", "No", "Total", "Track*"},

		// Missing or unrecognized inputs
		{"", "yes", "total", ""},
		{"active", "", "total", ""},
		{"active", "yes", "", ""},
		{"unknown", "yes", "total", ""},
	}
	for _, tc := range cases {
		if got := SSVCDecision(tc.exp, tc.auto, tc.ti); got != tc.want {
			t.Errorf("SSVCDecision(%q, %q, %q) = %q, want %q", tc.exp, tc.auto, tc.ti, got, tc.want)
		}
	}
}

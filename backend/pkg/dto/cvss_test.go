package dto

import (
	"testing"

	"github.com/goccy/go-json"
)

func TestVulnerabilityListItem_CVSSJSON(t *testing.T) {
	withCVSS := VulnerabilityListItem{
		VulnID:      "CVE-2024-1",
		Severity:    "CRITICAL",
		CVSSScore:   9.8,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		CVSSVersion: "3.1",
	}
	raw, err := json.Marshal(withCVSS)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["cvss_score"] != 9.8 || got["cvss_version"] != "3.1" || got["cvss_vector"] != withCVSS.CVSSVector {
		t.Fatalf("unexpected JSON: %s", raw)
	}

	unknown := VulnerabilityListItem{VulnID: "CVE-2024-2", Severity: "MEDIUM"}
	raw2, err := json.Marshal(unknown)
	if err != nil {
		t.Fatal(err)
	}
	var got2 map[string]any
	if err := json.Unmarshal(raw2, &got2); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"cvss_score", "cvss_vector", "cvss_version"} {
		if _, ok := got2[k]; ok {
			t.Errorf("unknown finding should omit %q, got %s", k, raw2)
		}
	}
}

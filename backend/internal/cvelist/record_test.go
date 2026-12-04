package cvelist

import (
	"strings"
	"testing"
	"time"
)

func TestParseRecordWithCISAADPAndSSVC(t *testing.T) {
	raw := `{
		"cveMetadata": {
			"cveId": "CVE-2024-3094",
			"state": "PUBLISHED",
			"dateUpdated": "2024-07-30T15:37:17.662Z"
		},
		"containers": {
			"cna": {
				"affected": [
					{"packageURL": "pkg:generic/xz-utils@5.6.0"},
					{"packageURL": "pkg:generic/xz-utils@5.6.0"}
				],
				"problemTypes": [
					{"descriptions": [{"cweId": "CWE-506"}]},
					{"descriptions": [{"cweId": "cwe-94"}]}
				],
				"metrics": [
					{"cvssV3_1": {"version": "3.1", "baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}
				]
			},
			"adp": [
				{
					"providerMetadata": {"shortName": "CISA-ADP", "dateUpdated": "2024-07-30T15:37:17.662Z"},
					"problemTypes": [
						{"descriptions": [{"cweId": "CWE-506"}, {"cweId": "CWE-123"}]}
					],
					"metrics": [
						{"cvssV3_1": {"version": "3.1", "baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
						{"other": {
							"type": "ssvc",
							"content": {
								"timestamp": "2024-04-02T04:00:23.138684Z",
								"options": [
									{"Exploitation": "active"},
									{"Automatable": "yes"},
									{"Technical Impact": "total"}
								]
							}
						}}
					]
				}
			]
		}
	}`

	rec, ok, err := ParseRecord(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseRecord() error = %v", err)
	}
	if !ok {
		t.Fatal("ParseRecord() ok = false, want true")
	}
	if rec.CVEID != "CVE-2024-3094" {
		t.Errorf("CVEID = %q, want CVE-2024-3094", rec.CVEID)
	}
	if rec.CNACVSS != 10.0 || rec.CNACVSSVersion != "3.1" {
		t.Errorf("CNACVSS = %v (%s), want 10.0 (3.1)", rec.CNACVSS, rec.CNACVSSVersion)
	}
	if rec.ADPCVSS != 9.8 || rec.ADPCVSSVersion != "3.1" {
		t.Errorf("ADPCVSS = %v (%s), want 9.8 (3.1)", rec.ADPCVSS, rec.ADPCVSSVersion)
	}
	if rec.SSVCExploitation != "active" || rec.SSVCAutomatable != "yes" || rec.SSVCTechnicalImpact != "total" {
		t.Errorf("SSVC = (%q, %q, %q), want (active, yes, total)", rec.SSVCExploitation, rec.SSVCAutomatable, rec.SSVCTechnicalImpact)
	}
	wantTS := time.Date(2024, 4, 2, 4, 0, 23, 138684000, time.UTC)
	if !rec.SSVCTimestamp.Equal(wantTS) {
		t.Errorf("SSVCTimestamp = %v, want %v", rec.SSVCTimestamp, wantTS)
	}
	if len(rec.CWEIDs) != 3 || rec.CWEIDs[0] != "CWE-123" || rec.CWEIDs[1] != "CWE-506" || rec.CWEIDs[2] != "CWE-94" {
		t.Errorf("CWEIDs = %v, want [CWE-123 CWE-506 CWE-94]", rec.CWEIDs)
	}
	if len(rec.AffectedPURLs) != 1 || rec.AffectedPURLs[0] != "pkg:generic/xz-utils@5.6.0" {
		t.Errorf("AffectedPURLs = %v, want [pkg:generic/xz-utils@5.6.0]", rec.AffectedPURLs)
	}
}

func TestParseRecordSkipsRejected(t *testing.T) {
	raw := `{"cveMetadata": {"cveId": "CVE-2024-0001", "state": "REJECTED"}}`
	_, ok, err := ParseRecord(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseRecord() error = %v", err)
	}
	if ok {
		t.Fatal("expected rejected CVE to be skipped")
	}
}

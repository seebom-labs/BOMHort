package cvelist

import (
	"slices"
	"testing"
	"time"
)

func TestNormalizeAndPath(t *testing.T) {
	cases := []struct {
		in       string
		wantCVE  string
		wantPath string
		ok       bool
	}{
		{"cve-2024-45338", "CVE-2024-45338", "cves/2024/45xxx/CVE-2024-45338.json", true},
		{"CVE-1999-0001", "CVE-1999-0001", "cves/1999/0xxx/CVE-1999-0001.json", true},
		{"CVE-2026-137408", "CVE-2026-137408", "cves/2026/137xxx/CVE-2026-137408.json", true},
		{"GHSA-w32m-9786-jp63", "", "", false},
		{"CVE-2024-123", "", "", false},
		{"CVE-2024-../etc", "", "", false},
	}
	for _, tc := range cases {
		cve, ok := NormalizeCVE(tc.in)
		if ok != tc.ok || cve != tc.wantCVE {
			t.Errorf("NormalizeCVE(%q) = (%q, %v), want (%q, %v)", tc.in, cve, ok, tc.wantCVE, tc.ok)
		}
		path, pok := CVEPath(tc.in)
		if pok != tc.ok || path != tc.wantPath {
			t.Errorf("CVEPath(%q) = (%q, %v), want (%q, %v)", tc.in, path, pok, tc.wantPath, tc.ok)
		}
	}
}

func TestParseRecord_CISAADP_SSVC_CWE_PURLs(t *testing.T) {
	// Models real CVE JSON 5.1/5.2 structure (CNA description CWE + ADP CVSS/SSVC/CWE + packageURL).
	raw := []byte(`{
		"dataType": "CVE_RECORD",
		"dataVersion": "5.2",
		"cveMetadata": {
			"cveId": "CVE-2024-45338",
			"state": "published",
			"datePublished": "2024-12-18T20:38:22.660Z",
			"dateUpdated": "2025-02-21T18:03:32.301Z"
		},
		"containers": {
			"cna": {
				"affected": [
					{
						"vendor": "golang.org/x/net",
						"product": "golang.org/x/net/html",
						"packageURL": "pkg:golang/golang.org/x/net"
					},
					{
						"vendor": "golang.org/x/net",
						"product": "golang.org/x/net/html",
						"packageURL": "pkg:golang/golang.org/x/net"
					}
				],
				"problemTypes": [
					{
						"descriptions": [
							{
								"lang": "en",
								"description": "CWE-405: Asymmetric Resource Consumption (Amplification)"
							}
						]
					}
				]
			},
			"adp": [
				{
					"title": "Other ADP",
					"metrics": [
						{
							"cvssV3_0": {
								"version": "3.0",
								"baseScore": 9.1,
								"vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
							}
						}
					]
				},
				{
					"providerMetadata": {
						"orgId": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						"shortName": "CISA-ADP",
						"dateUpdated": "2024-12-31T19:55:04.864Z"
					},
					"problemTypes": [
						{
							"descriptions": [
								{
									"type": "CWE",
									"cweId": "CWE-1333",
									"lang": "en",
									"description": "CWE-1333 Inefficient Regular Expression Complexity"
								}
							]
						}
					],
					"affected": [
						{"packageURL": "pkg:golang/golang.org/x/net/html"}
					],
					"metrics": [
						{
							"cvssV3_1": {
								"version": "3.1",
								"baseScore": 5.3,
								"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"
							}
						},
						{
							"other": {
								"type": "ssvc",
								"content": {
									"timestamp": "2024-12-31T19:51:42.228627Z",
									"id": "CVE-2024-45338",
									"options": [
										{"Exploitation": "active"},
										{"Automatable": "yes"},
										{"Technical Impact": "total"}
									],
									"role": "CISA Coordinator",
									"version": "2.0.3"
								}
							}
						}
					]
				}
			]
		}
	}`)

	rec, err := ParseRecord(raw)
	if err != nil {
		t.Fatalf("ParseRecord: %v", err)
	}
	if rec.CVEID != "CVE-2024-45338" || rec.State != "PUBLISHED" {
		t.Fatalf("metadata = (%q, %q)", rec.CVEID, rec.State)
	}
	if rec.CNACVSSScore != 0 || rec.CNACVSSVector != "" {
		t.Errorf("unexpected CNA CVSS: %+v", rec)
	}
	if rec.ADPCVSSVersion != "3.1" || rec.ADPCVSSScore != 5.3 || rec.ADPCVSSVector == "" {
		t.Errorf("ADP CVSS = (%q, %v, %q), want CISA ADP 3.1/5.3", rec.ADPCVSSVersion, rec.ADPCVSSScore, rec.ADPCVSSVector)
	}
	if rec.SSVCExploitation != "active" || rec.SSVCAutomatable != "yes" || rec.SSVCTechnicalImpact != "total" {
		t.Errorf("SSVC = (%q, %q, %q)", rec.SSVCExploitation, rec.SSVCAutomatable, rec.SSVCTechnicalImpact)
	}
	wantTS := time.Date(2024, 12, 31, 19, 51, 42, 228627000, time.UTC)
	if !rec.SSVCTimestamp.Equal(wantTS) {
		t.Errorf("SSVCTimestamp = %v, want %v", rec.SSVCTimestamp, wantTS)
	}
	if wantCWEs := []string{"CWE-1333", "CWE-405"}; !slices.Equal(rec.CWEIDs, wantCWEs) {
		t.Errorf("CWEIDs = %v, want %v", rec.CWEIDs, wantCWEs)
	}
	wantPURLs := []string{"pkg:golang/golang.org/x/net", "pkg:golang/golang.org/x/net/html"}
	if !slices.Equal(rec.AffectedPURLs, wantPURLs) {
		t.Errorf("AffectedPURLs = %v, want %v", rec.AffectedPURLs, wantPURLs)
	}
}

func TestParseRecord_CVSSVersionPreference(t *testing.T) {
	raw := []byte(`{
		"cveMetadata": {"cveId": "CVE-2025-0001", "state": "PUBLISHED", "dateUpdated": "2025-01-02T03:04:05Z"},
		"containers": {
			"cna": {
				"metrics": [
					{"cvssV3_1": {"version": "3.1", "baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}},
					{"cvssV4_0": {"version": "4.0", "baseScore": 8.7, "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"}}
				]
			}
		}
	}`)
	rec, err := ParseRecord(raw)
	if err != nil {
		t.Fatalf("ParseRecord: %v", err)
	}
	if rec.CNACVSSVersion != "4.0" || rec.CNACVSSScore != 8.7 {
		t.Errorf("CNA CVSS = (%q, %v), want 4.0 / 8.7", rec.CNACVSSVersion, rec.CNACVSSScore)
	}
}

func TestParseRecord_RejectedRecord(t *testing.T) {
	raw := []byte(`{"cveMetadata": {"cveId": "CVE-2023-9999", "state": "REJECTED", "dateUpdated": "2024-01-01T00:00:00Z"}, "containers": {}}`)
	rec, err := ParseRecord(raw)
	if err != nil {
		t.Fatalf("ParseRecord: %v", err)
	}
	if rec.State != "REJECTED" || len(rec.CWEIDs) != 0 || len(rec.AffectedPURLs) != 0 {
		t.Errorf("unexpected rejected record: %+v", rec)
	}
}

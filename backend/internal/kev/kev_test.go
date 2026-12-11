package kev

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNormalizeCVE(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"CVE-2021-44228", "CVE-2021-44228", true},
		{"  cve-2024-123456 ", "CVE-2024-123456", true},
		{"GHSA-jfh8-c2jp-5v3q", "", false},
		{"CVE-2021-123", "", false},
		{"", "", false},
	}
	for _, tc := range tests {
		got, ok := NormalizeCVE(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("NormalizeCVE(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseCISA(t *testing.T) {
	const sample = `{
		"title": "CISA Catalog of Known Exploited Vulnerabilities",
		"catalogVersion": "2026.12.01",
		"dateReleased": "2026-12-01T15:30:00.0000Z",
		"count": 4,
		"vulnerabilities": [
			{
				"cveID": "cve-2024-3094",
				"dateAdded": "2024-04-01",
				"dueDate": "2024-04-22",
				"knownRansomwareCampaignUse": "Unknown",
				"requiredAction": "  Apply mitigations   per vendor instructions. \n"
			},
			{
				"cveID": "CVE-2021-44228",
				"dateAdded": "2021-12-10",
				"dueDate": "2021-12-24",
				"knownRansomwareCampaignUse": "Known",
				"requiredAction": "Apply updates per vendor instructions."
			},
			{
				"cveID": "CVE-2021-44228",
				"dateAdded": "2021-12-11",
				"dueDate": "2021-12-25",
				"knownRansomwareCampaignUse": "Unknown",
				"requiredAction": "Duplicate should be skipped."
			},
			{
				"cveID": "NOT-A-CVE",
				"dateAdded": "2024-01-01",
				"dueDate": "2024-01-21"
			},
			{
				"cveID": "CVE-2024-99999",
				"dateAdded": "bad-date",
				"dueDate": "2024-01-21"
			}
		]
	}`

	cat, err := ParseCISA(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("ParseCISA error: %v", err)
	}
	if cat.CatalogVersion != "2026.12.01" {
		t.Errorf("CatalogVersion = %q, want 2026.12.01", cat.CatalogVersion)
	}
	if cat.DateReleased != "2026-12-01T15:30:00.0000Z" {
		t.Errorf("DateReleased = %q, want 2026-12-01T15:30:00.0000Z", cat.DateReleased)
	}
	if len(cat.Entries) != 3 {
		t.Fatalf("len(Entries) = %d, want 3: %+v", len(cat.Entries), cat.Entries)
	}

	first := cat.Entries[0]
	if first.CVEID != "CVE-2021-44228" || first.Source != SourceCISA || !first.KnownRansomwareUse {
		t.Errorf("first entry = %+v, want CVE-2021-44228 cisa ransomware=true", first)
	}
	if !first.DateAdded.Equal(time.Date(2021, 12, 10, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("first DateAdded = %v, want 2021-12-10", first.DateAdded)
	}
	if !first.DueDate.Equal(time.Date(2021, 12, 24, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("first DueDate = %v, want 2021-12-24", first.DueDate)
	}

	second := cat.Entries[1]
	if second.CVEID != "CVE-2024-3094" || second.KnownRansomwareUse {
		t.Errorf("second entry = %+v, want CVE-2024-3094 ransomware=false", second)
	}
	if second.RequiredAction != "Apply mitigations per vendor instructions." {
		t.Errorf("second RequiredAction = %q", second.RequiredAction)
	}

	third := cat.Entries[2]
	if third.CVEID != "CVE-2024-99999" || !third.DateAdded.IsZero() {
		t.Errorf("third entry = %+v, want CVE-2024-99999 kept with zero DateAdded", third)
	}
	if !third.DueDate.Equal(time.Date(2024, 1, 21, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("third DueDate = %v, want 2024-01-21", third.DueDate)
	}
}

func TestParseCISA_EmptyAndInvalid(t *testing.T) {
	if _, err := ParseCISA(strings.NewReader(`{"catalogVersion":"2026.12.01","vulnerabilities":[]}`)); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty vulnerabilities: got err %v, want ErrEmpty", err)
	}
	if _, err := ParseCISA(strings.NewReader(`{not-json`)); err == nil {
		t.Error("invalid JSON: expected error, got nil")
	}
}

package osvutil

import (
	"reflect"
	"slices"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

func TestDeduplicate(t *testing.T) {
	tests := []struct {
		name string
		in   []osv.VulnEntry
		want []osv.VulnEntry
	}{
		{"empty", nil, nil},
		{"mutual aliases", []osv.VulnEntry{
			{ID: "PYSEC-2026-161", Aliases: []string{"GHSA-86qp-5c8j-p5mr", "CVE-2026-48710"}},
			{ID: "GHSA-86qp-5c8j-p5mr", Summary: "kept", Aliases: []string{"PYSEC-2026-161", "CVE-2026-48710"}},
		}, []osv.VulnEntry{
			{ID: "GHSA-86qp-5c8j-p5mr", Summary: "kept", Aliases: []string{"CVE-2026-48710", "PYSEC-2026-161"}},
		}},
		{"transitive bridge", []osv.VulnEntry{
			{ID: "A", Aliases: []string{"X"}}, {ID: "B", Aliases: []string{"Y"}},
			{ID: "Z", Aliases: []string{"X", "Y", "", "Z"}},
		}, []osv.VulnEntry{{ID: "A", Aliases: []string{"B", "X", "Y", "Z"}}}},
		{"one-sided alias keeps discarded ID", []osv.VulnEntry{
			{ID: "A", Aliases: []string{"B"}},
			{ID: "B", Severity: []osv.Severity{{Type: "CVSS_V3", Score: "9.8"}}},
		}, []osv.VulnEntry{{ID: "B", Aliases: []string{"A"}, Severity: []osv.Severity{{Type: "CVSS_V3", Score: "9.8"}}}}},
		{"prefer highest severity", []osv.VulnEntry{
			{ID: "DRUPAL-CVE-2020-13665", Aliases: []string{"GHSA-2c3m-3v6j-2x47"}},
			{ID: "GHSA-2c3m-3v6j-2x47", Aliases: []string{"DRUPAL-CVE-2020-13665"}, Severity: []osv.Severity{{Type: "CVSS_V3", Score: "9.8"}}, Summary: "critical"},
		}, []osv.VulnEntry{
			{ID: "GHSA-2c3m-3v6j-2x47", Aliases: []string{"DRUPAL-CVE-2020-13665"}, Severity: []osv.Severity{{Type: "CVSS_V3", Score: "9.8"}}, Summary: "critical"},
		}},
		{"prefer higher CVSS within severity", []osv.VulnEntry{
			{ID: "A", Aliases: []string{"B"}, Severity: []osv.Severity{{Type: "CVSS_V3", Score: "8.0"}}},
			{ID: "B", Severity: []osv.Severity{{Type: "CVSS_V3", Score: "8.5"}}},
		}, []osv.VulnEntry{
			{ID: "B", Aliases: []string{"A"}, Severity: []osv.Severity{{Type: "CVSS_V3", Score: "8.5"}}},
		}},
		{"prefer summary on rating tie", []osv.VulnEntry{
			{ID: "A", Aliases: []string{"B"}},
			{ID: "B", Summary: "description"},
		}, []osv.VulnEntry{
			{ID: "B", Summary: "description", Aliases: []string{"A"}},
		}},
		{"fallback summary and fixed version", []osv.VulnEntry{
			{ID: "A", Aliases: []string{"B"}, Severity: []osv.Severity{{Type: "CVSS_V3", Score: "9.8"}}},
			{
				ID: "B", Summary: "description",
				Affected: []osv.Affected{{
					Package: osv.AffectedPackage{PURL: "pkg:npm/example"},
					Ranges:  []osv.Range{{Events: []osv.Event{{Fixed: "2.0.0"}}}},
				}},
			},
		}, []osv.VulnEntry{
			{
				ID: "A", Aliases: []string{"B"}, Summary: "description",
				Severity: []osv.Severity{{Type: "CVSS_V3", Score: "9.8"}},
				Affected: []osv.Affected{{
					Package: osv.AffectedPackage{PURL: "pkg:npm/example"},
					Ranges:  []osv.Range{{Events: []osv.Event{{Fixed: "2.0.0"}}}},
				}},
			},
		}},
		{"fallback fixed version without concatenating affected data", []osv.VulnEntry{
			{
				ID: "A", Aliases: []string{"B"}, Severity: []osv.Severity{{Type: "CVSS_V3", Score: "9.8"}},
				Affected: []osv.Affected{{Package: osv.AffectedPackage{Name: "primary"}}},
			},
			{
				ID: "B",
				Affected: []osv.Affected{{
					Package: osv.AffectedPackage{Name: "alternate"},
					Ranges:  []osv.Range{{Events: []osv.Event{{Fixed: "2.0.0"}}}},
				}},
			},
		}, []osv.VulnEntry{
			{
				ID: "A", Aliases: []string{"B"}, Severity: []osv.Severity{{Type: "CVSS_V3", Score: "9.8"}},
				Affected: []osv.Affected{{
					Package: osv.AffectedPackage{Name: "alternate"},
					Ranges:  []osv.Range{{Events: []osv.Event{{Fixed: "2.0.0"}}}},
				}},
			},
		}},
		{"merge group CWE ids", []osv.VulnEntry{
			{ID: "A", Aliases: []string{"B"}, DatabaseSpecific: map[string]interface{}{"cwe_ids": []interface{}{"CWE-79"}}},
			{ID: "B", DatabaseSpecific: map[string]interface{}{"cwe_ids": []interface{}{"CWE-80"}}},
		}, []osv.VulnEntry{
			{ID: "A", Aliases: []string{"B"}, DatabaseSpecific: map[string]interface{}{"cwe_ids": []interface{}{"CWE-79", "CWE-80"}}},
		}},
		{"cross-linked CVEs remain one group and keep every ID", []osv.VulnEntry{
			{ID: "GHSA-x32m-mvfj-52xv", Aliases: []string{"GHSA-2vgg-9h6w-m454", "CVE-2024-21652"}},
			{ID: "GHSA-2vgg-9h6w-m454", Aliases: []string{"GHSA-x32m-mvfj-52xv", "CVE-2024-21662"}},
		}, []osv.VulnEntry{
			{ID: "GHSA-2vgg-9h6w-m454", Aliases: []string{"CVE-2024-21652", "CVE-2024-21662", "GHSA-x32m-mvfj-52xv"}},
		}},
		{"related and upstream are not aliases", []osv.VulnEntry{
			{ID: "A", Related: []string{"B"}, Upstream: []string{"CVE-2026-1234"}},
			{ID: "B", Upstream: []string{"CVE-2026-1234"}},
		}, []osv.VulnEntry{
			{ID: "A", Related: []string{"B"}, Upstream: []string{"CVE-2026-1234"}},
			{ID: "B", Upstream: []string{"CVE-2026-1234"}},
		}},
		{"duplicate ID", []osv.VulnEntry{
			{ID: "A", Aliases: []string{"X"}}, {ID: "A", Aliases: []string{"Y"}},
		}, []osv.VulnEntry{{ID: "A", Aliases: []string{"X", "Y"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := make([]osv.VulnEntry, len(tt.in))
			for i, entry := range tt.in {
				original[i] = entry
				original[i].Aliases = slices.Clone(entry.Aliases)
			}
			for range 2 {
				if got := Deduplicate(tt.in); !reflect.DeepEqual(got, tt.want) {
					t.Fatalf("got %+v, want %+v", got, tt.want)
				}
				if !slices.EqualFunc(tt.in, original, func(a, b osv.VulnEntry) bool { return reflect.DeepEqual(a, b) }) {
					t.Fatal("input mutated")
				}
				slices.Reverse(tt.in)
				slices.Reverse(original)
			}
		})
	}
}

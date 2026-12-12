package clickhouse

import (
	"reflect"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func day(d int) time.Time { return time.Date(2026, 3, d, 0, 0, 0, 0, time.UTC) }

// days returns the starts of n daily buckets beginning at day(first).
func days(first, n int) []time.Time {
	out := make([]time.Time, n)
	for i := range out {
		out[i] = day(first + i)
	}
	return out
}

func sev(total, critical, high, medium, low uint64) dto.SeverityCounts {
	return dto.SeverityCounts{Total: total, Critical: critical, High: high, Medium: medium, Low: low}
}

func TestBuildTrendPoints(t *testing.T) {
	noon := func(d int) time.Time { return day(d).Add(12 * time.Hour) }
	type want struct {
		ingested   uint64
		findings   dto.SeverityCounts
		suppressed uint64
		violations uint64
	}
	tests := []struct {
		name       string
		versions   []trendVersion
		counts     map[string][]trendCount
		violations map[string]uint64
		starts     []time.Time
		end        time.Time
		want       []want
	}{
		{
			name: "a newer version replaces the old one from its ingest on",
			versions: []trendVersion{
				{id: "v1", project: "a", ingested: noon(1), rank: 1},
				{id: "v2", project: "a", ingested: noon(3), rank: 2},
			},
			counts: map[string][]trendCount{
				"v1": {{severity: "HIGH", discovered: day(1), n: 2}},
				"v2": {{severity: "HIGH", discovered: day(3), n: 1}},
			},
			violations: map[string]uint64{"v1": 4, "v2": 1},
			starts:     days(1, 4),
			end:        day(5),
			want: []want{
				{1, sev(2, 0, 2, 0, 0), 0, 4},
				{0, sev(2, 0, 2, 0, 0), 0, 4},
				{1, sev(1, 0, 1, 0, 0), 0, 1},
				{0, sev(1, 0, 1, 0, 0), 0, 1},
			},
		},
		{
			name: "a backport ingested later does not replace the higher version",
			versions: []trendVersion{
				{id: "v2", project: "a", ingested: noon(1), rank: 2},
				{id: "v1", project: "a", ingested: noon(2), rank: 1},
			},
			counts: map[string][]trendCount{
				"v2": {{severity: "LOW", discovered: day(1), n: 1}},
				"v1": {{severity: "CRITICAL", discovered: day(2), n: 5}},
			},
			starts: days(1, 3),
			end:    day(4),
			want: []want{
				{1, sev(1, 0, 0, 0, 1), 0, 0},
				{1, sev(1, 0, 0, 0, 1), 0, 0},
				{0, sev(1, 0, 0, 0, 1), 0, 0},
			},
		},
		{
			name:     "a finding discovered later does not count before its discovery",
			versions: []trendVersion{{id: "v1", project: "a", ingested: noon(1), rank: 1}},
			counts: map[string][]trendCount{"v1": {
				{severity: "MEDIUM", discovered: day(1), n: 1},
				{severity: "CRITICAL", discovered: day(3), n: 1},
			}},
			starts: days(1, 3),
			end:    day(4),
			want: []want{
				{1, sev(1, 0, 0, 1, 0), 0, 0},
				{0, sev(1, 0, 0, 1, 0), 0, 0},
				{0, sev(2, 1, 0, 1, 0), 0, 0},
			},
		},
		{
			name:     "a VEX suppression counts from the ingest of its statement",
			versions: []trendVersion{{id: "v1", project: "a", ingested: noon(1), rank: 1}},
			counts: map[string][]trendCount{"v1": {
				{severity: "HIGH", discovered: day(1), suppressedAt: noon(2), n: 3},
				{severity: "HIGH", discovered: day(1), n: 1},
			}},
			starts: days(1, 3),
			end:    day(4),
			want: []want{
				{1, sev(4, 0, 4, 0, 0), 0, 0},
				{0, sev(1, 0, 1, 0, 0), 3, 0},
				{0, sev(1, 0, 1, 0, 0), 3, 0},
			},
		},
		{
			name: "an SBOM ingested exactly at a bucket end belongs to the next bucket",
			versions: []trendVersion{
				{id: "v1", project: "a", ingested: day(1), rank: 1},
				{id: "v2", project: "a", ingested: day(2), rank: 2},
			},
			counts: map[string][]trendCount{
				"v1": {{severity: "LOW", discovered: day(1), n: 1}},
				"v2": {{severity: "LOW", discovered: day(1), n: 2}},
			},
			starts: days(1, 2),
			end:    day(3),
			want: []want{
				{1, sev(1, 0, 0, 0, 1), 0, 0},
				{1, sev(2, 0, 0, 0, 2), 0, 0},
			},
		},
		{
			name: "SBOMs ingested before the range count as state, not as ingested",
			versions: []trendVersion{
				{id: "old", project: "a", ingested: day(1), rank: 1},
				{id: "b1", project: "b", ingested: noon(5), rank: 1},
			},
			counts: map[string][]trendCount{
				"old": {{severity: "HIGH", discovered: day(1), n: 1}},
				"b1":  {{severity: "HIGH", discovered: day(5), n: 2}},
			},
			violations: map[string]uint64{"old": 1, "b1": 2},
			starts:     days(5, 1),
			end:        day(6),
			want:       []want{{1, sev(3, 0, 3, 0, 0), 0, 3}},
		},
		{
			name:   "no SBOM in scope gives empty buckets",
			starts: days(1, 2),
			end:    day(3),
			want:   []want{{}, {}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildTrendPoints(tt.versions, tt.counts, tt.violations, tt.starts, tt.end)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d points, want %d", len(got), len(tt.want))
			}
			for i, w := range tt.want {
				g := got[i]
				wantEnd := tt.end
				if i+1 < len(tt.starts) {
					wantEnd = tt.starts[i+1]
				}
				if g.Start != tt.starts[i].Format(time.RFC3339) || g.End != wantEnd.Format(time.RFC3339) {
					t.Errorf("point %d bounds = %s..%s", i, g.Start, g.End)
				}
				if g.SBOMsIngested != w.ingested || g.Findings != w.findings ||
					g.SuppressedByVEX != w.suppressed || g.LicenseViolations != w.violations {
					t.Errorf("point %d = ingested %d findings %+v suppressed %d violations %d, want %+v",
						i, g.SBOMsIngested, g.Findings, g.SuppressedByVEX, g.LicenseViolations, w)
				}
			}
		})
	}
}

func TestBuildProjectTrend(t *testing.T) {
	versions := []trendVersion{
		// 1.1.0 is a backport ingested after 1.2.0: the order is the
		// version order, not the ingest order.
		{id: "c", version: "1.2.0", ingested: day(5), rank: 3},
		{id: "a", version: "1.0.0", ingested: day(1), rank: 1},
		{id: "b", version: "1.1.0", ingested: day(9), rank: 2},
	}
	findings := map[string][]projectFinding{
		"a": {
			{vulnID: "CVE-1", purl: "pkg:npm/lodash@4.17.20", severity: "HIGH"},
			{vulnID: "CVE-2", purl: "pkg:npm/qs@6.5.0", severity: "MEDIUM"},
			{vulnID: "CVE-3", purl: "pkg:npm/ms@2.0.0", severity: "LOW", suppressed: true},
		},
		"b": {
			// CVE-1 stays open after the upgrade: same package, other version.
			{vulnID: "CVE-1", purl: "pkg:npm/lodash@4.17.21?arch=x", severity: "HIGH"},
			{vulnID: "CVE-4", purl: "pkg:npm/@scope/pkg@1.0.0", severity: "CRITICAL"},
		},
		"c": {
			{vulnID: "CVE-4", purl: "pkg:npm/@scope/pkg@1.0.1", severity: "CRITICAL", suppressed: true},
		},
	}
	packages := map[string]uint64{"a": 10, "b": 12, "c": 12}
	violations := map[string]uint64{"b": 1}

	got := buildProjectTrend(versions, findings, packages, violations)
	want := []dto.ProjectTrendPoint{
		{SBOMID: "a", Version: "1.0.0", IngestedAt: day(1).Format(time.RFC3339), Packages: 10,
			Findings: sev(2, 0, 1, 1, 0), SuppressedByVEX: 1},
		{SBOMID: "b", Version: "1.1.0", IngestedAt: day(9).Format(time.RFC3339), Packages: 12,
			Findings: sev(2, 1, 1, 0, 0), New: 1, Fixed: 1, LicenseViolations: 1},
		{SBOMID: "c", Version: "1.2.0", IngestedAt: day(5).Format(time.RFC3339), Packages: 12,
			SuppressedByVEX: 1, Fixed: 2},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("buildProjectTrend =\n%+v\nwant\n%+v", got, want)
	}
}

func TestPurlWithoutVersion(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:npm/lodash@4.17.21":                    "pkg:npm/lodash",
		"pkg:npm/@scope/name@1.0.0":                 "pkg:npm/@scope/name",
		"pkg:npm/@scope/name":                       "pkg:npm/@scope/name",
		"pkg:npm/%40scope/name@1.0.0":               "pkg:npm/%40scope/name",
		"pkg:deb/debian/openssl@3.0.11?distro=x@y":  "pkg:deb/debian/openssl",
		"pkg:golang/github.com/a/b@v1.2.3#sub/dir":  "pkg:golang/github.com/a/b",
		"pkg:apk/alpine/musl@1.2.5-r3?arch=aarch64": "pkg:apk/alpine/musl",
		"pkg:generic/no-version":                    "pkg:generic/no-version",
		"":                                          "",
	} {
		if got := purlWithoutVersion(in); got != want {
			t.Errorf("purlWithoutVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

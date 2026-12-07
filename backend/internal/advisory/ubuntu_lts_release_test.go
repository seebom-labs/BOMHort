package advisory

import (
	"context"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

func TestAffectedKey_MultiSegmentEcosystemReleases(t *testing.T) {
	cases := []struct {
		eco     string
		name    string
		wantKey string
		wantRel string
	}{
		{"Ubuntu:22.04:LTS", "openssl", "deb/ubuntu/openssl", "22.04"},
		{"Ubuntu:20.04:LTS", "openssl", "deb/ubuntu/openssl", "20.04"},
		{"Ubuntu:Pro:22.04:LTS", "openssl", "deb/ubuntu/openssl", "22.04"},
		{"Ubuntu:23.10", "openssl", "deb/ubuntu/openssl", "23.10"},
		{"Alpine:v3.18", "zlib", "apk/alpine/zlib", "3.18"},
	}

	for _, tc := range cases {
		t.Run(tc.eco, func(t *testing.T) {
			gotKey, gotRel := affectedKey("", tc.eco, tc.name)
			if gotKey != tc.wantKey || gotRel != tc.wantRel {
				t.Errorf("affectedKey(\"\", %q, %q) = (%q, %q), want (%q, %q)",
					tc.eco, tc.name, gotKey, gotRel, tc.wantKey, tc.wantRel)
			}
		})
	}
}

func TestMatch_UbuntuLTSDistroRelease(t *testing.T) {
	rec := osv.VulnEntry{
		ID:      "UBUNTU-CVE-2026-0001",
		Aliases: []string{"CVE-2026-0001"},
		Affected: []osv.Affected{{
			Package: osv.AffectedPackage{Ecosystem: "Ubuntu:22.04:LTS", Name: "openssl"},
			Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "3.0.2-0ubuntu1.16"}}}},
		}},
	}
	ubuntu := Source{Name: "ubuntu", Index: "https://feed.example/ubuntu/all.json", Prefixes: []string{"pkg:deb/ubuntu"}}
	store := &memStore{recs: []StoredRecord{{Source: "ubuntu", Record: rec}}}
	m := NewMatcher([]Source{ubuntu}, store)

	matchingPURL := "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?arch=amd64&distro=ubuntu-22.04"
	if got, err := m.Match(context.Background(), []string{matchingPURL}, nil); err != nil || len(got) != 1 {
		t.Errorf("Ubuntu 22.04 package against Ubuntu:22.04:LTS: findings = %+v, err = %v, want 1 finding", got, err)
	}

	otherReleasePURL := "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?arch=amd64&distro=ubuntu-20.04"
	if got, err := m.Match(context.Background(), []string{otherReleasePURL}, nil); err != nil || len(got) != 0 {
		t.Errorf("Ubuntu 20.04 package matched Ubuntu:22.04:LTS record: findings = %+v, err = %v, want 0", got, err)
	}
}

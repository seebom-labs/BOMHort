package cryptolibrary

import "testing"

func TestDefaultExactMatches(t *testing.T) {
	catalog, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"pkg:deb/debian/libssl3@3.0.11-1?arch=amd64",
		"pkg:golang/golang.org/x/crypto@v0.36.0",
		"pkg:golang/stdlib@go1.24.2",
		"pkg:deb/debian/libsodium23@1.0.18",
		"pkg:deb/ubuntu/libgnutls30@3.8.0",
		"pkg:apk/alpine/wolfssl@5.7.0",
		"pkg:pypi/tink@1.9.0",
		"pkg:maven/com.google.crypto.tink/tink@1.9.0",
	} {
		result, found := catalog.Match(raw, "")
		if !found || result.PQCCapability != "unknown" {
			t.Errorf("%s: %+v found=%v", raw, result, found)
		}
	}
	for _, raw := range []string{"pkg:deb/debian/openssl-helper@1", "pkg:deb/other/openssl@1", "openssl", "pkg:npm/cryptocurrency@1"} {
		if _, found := catalog.Match(raw, "1"); found {
			t.Errorf("false positive %s", raw)
		}
	}
}

func TestGoStandardLibraryVersionDoesNotProvePQCUse(t *testing.T) {
	catalog, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	got, found := catalog.Match("pkg:golang/stdlib@go1.24.2", "go1.24.2")
	if !found || got.PQCCapability != "unknown" || got.PQCFrom != "" {
		t.Fatalf("unexpected toolchain assessment: %+v, found %v", got, found)
	}
}

func TestCapabilityRequiresConsistentComparableEvidence(t *testing.T) {
	catalog, err := Parse([]byte(`[
	  {"match":"pkg:cargo/example","name":"Example","pqc_from":"2.0.0","pqc_source":"reviewed source"},
	  {"match":"pkg:deb/debian/example","name":"Example distro","pqc_from":"2.0.0","pqc_source":"reviewed source"}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		purl, version, status string
	}{
		{"pkg:cargo/example@2.0.0", "2.0.0", "catalogued_capability"},
		{"pkg:cargo/example@2.0.0-rc.1", "2.0.0-rc.1", "unknown"},
		{"pkg:cargo/example@2.0.0", "1.0.0", "unknown"},
		{"pkg:cargo/example@v2.0.0", "", "unknown"},
		{"pkg:cargo/example@invalid", "invalid", "unknown"},
		{"pkg:deb/debian/example@2.0.0", "2.0.0", "unknown"},
	} {
		got, found := catalog.Match(tc.purl, tc.version)
		if !found || got.PQCCapability != tc.status {
			t.Errorf("%s: %+v, found %v", tc.purl, got, found)
		}
	}
}

func TestDefaultOpenSSLPQCThreshold(t *testing.T) {
	catalog, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		version, status string
	}{
		{"3.4.0", "unknown"},
		{"3.5.0-rc.1", "unknown"},
		{"3.5.0", "catalogued_capability"},
		{"3.5.1", "catalogued_capability"},
	} {
		got, found := catalog.Match("pkg:conan/openssl@"+tc.version, tc.version)
		if !found || got.PQCCapability != tc.status || got.PQCSource == "" {
			t.Errorf("%s: %+v, found %v", tc.version, got, found)
		}
	}
}


func TestRejectInvalidCatalog(t *testing.T) {
	for _, input := range []string{
		`null`, `{}`, `[] true`,
		`[{"match":"pkg:deb/*/openssl","name":"x"}]`,
		`[{"match":"pkg:cargo/example@1","name":"x"}]`,
		`[{"match":"pkg:cargo/example","name":"x","pqc_from":"1.0"}]`,
		`[{"match":"pkg:cargo/example","name":"x"},{"match":"pkg:cargo/example","name":"y"}]`,
		`[{"match":"pkg:cargo/example","name":"x","unexpected":true}]`,
	} {
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
}

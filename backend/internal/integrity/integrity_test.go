package integrity

import "testing"

func TestStrongest(t *testing.T) {
	tests := []struct {
		name   string
		hashes []Hash
		want   string
	}{
		{"none", nil, ""},
		{"single sha1", []Hash{{"SHA1", "ABCD"}}, "sha1:abcd"},
		{"prefers sha512 over sha256 and sha1",
			[]Hash{{"SHA1", "aa"}, {"SHA-512", "cc"}, {"SHA256", "bb"}}, "sha512:cc"},
		{"prefers sha256 over md5", []Hash{{"MD5", "aa"}, {"SHA-256", "bb"}}, "sha256:bb"},
		{"ignores unknown algorithms", []Hash{{"BLAKE3", "aa"}}, ""},
		{"ignores empty values", []Hash{{"SHA256", ""}, {"MD5", "ee"}}, "md5:ee"},
		{"trims whitespace", []Hash{{" sha-384 ", " FF "}}, "sha384:ff"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Strongest(tt.hashes); got != tt.want {
				t.Errorf("Strongest(%v) = %q, want %q", tt.hashes, got, tt.want)
			}
		})
	}
}

func TestVerify(t *testing.T) {
	tests := []struct {
		name     string
		sbom     string
		registry []string
		want     Status
	}{
		{"no sbom hash", "", []string{"sha1:aa"}, Unverifiable},
		{"registry publishes none", "sha1:aa", nil, Unverifiable},
		{"matching algorithm and value", "sha1:aa", []string{"sha1:aa"}, Verified},
		{"same algorithm, different value", "sha1:aa", []string{"sha1:bb"}, Mismatch},
		{"no common algorithm", "sha256:aa", []string{"sha1:aa"}, Unverifiable},
		{"any registry file matching verifies", "sha256:bb",
			[]string{"sha256:aa", "sha256:bb"}, Verified},
		{"case-insensitive", "sha1:AA", []string{"SHA1:aa"}, Verified},
		{"malformed sbom hash", "aa", []string{"sha1:aa"}, Unverifiable},
		{"sbom hash without value", "sha1:", []string{"sha1:"}, Unverifiable},
		{"malformed registry entry is skipped", "sha1:aa", []string{"aa", "sha1:aa"}, Verified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Verify(tt.sbom, tt.registry); got != tt.want {
				t.Errorf("Verify(%q, %v) = %q, want %q", tt.sbom, tt.registry, got, tt.want)
			}
		})
	}
}

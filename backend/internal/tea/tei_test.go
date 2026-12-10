package tea

import (
	"testing"
)

func TestTEIEncodingAndParsing(t *testing.T) {
	origPURL := "pkg:golang/github.com/seebom-labs/bomhort@v0.8.0"

	// 1. Encode into tei:// and parse back
	teiURI := EncodePURLTEI("products.example.com", origPURL)
	if teiURI == "" {
		t.Fatal("expected non-empty teiURI")
	}

	parsed, err := ParseTEI(teiURI)
	if err != nil {
		t.Fatalf("ParseTEI(%q) failed: %v", teiURI, err)
	}
	if parsed.Domain != "products.example.com" {
		t.Errorf("Domain = %q, want 'products.example.com'", parsed.Domain)
	}
	if parsed.Type != "purl" {
		t.Errorf("Type = %q, want 'purl'", parsed.Type)
	}
	if parsed.PURL != origPURL {
		t.Errorf("PURL = %q, want %q", parsed.PURL, origPURL)
	}

	// 2. Encode into urn:tei: and parse back
	urnTEI := EncodeURNTEI(origPURL)
	parsedURN, err := ParseTEI(urnTEI)
	if err != nil {
		t.Fatalf("ParseTEI(%q) failed: %v", urnTEI, err)
	}
	if parsedURN.Type != "purl" {
		t.Errorf("Type = %q, want 'purl'", parsedURN.Type)
	}
	if parsedURN.PURL != origPURL {
		t.Errorf("PURL = %q, want %q", parsedURN.PURL, origPURL)
	}

	// 3. Official spec example from tei-types/purl.md:
	// tei://example.com/purl/cGtnOm1hdmVuL2NvbW1vbnMtaW8vY29tbW9ucy1pb0AyLjIyLjA
	specExample := "tei://example.com/purl/cGtnOm1hdmVuL2NvbW1vbnMtaW8vY29tbW9ucy1pb0AyLjIyLjA"
	parsedSpec, err := ParseTEI(specExample)
	if err != nil {
		t.Fatalf("ParseTEI(specExample) failed: %v", err)
	}
	wantSpecPURL := "pkg:maven/commons-io/commons-io@2.22.0"
	if parsedSpec.PURL != wantSpecPURL {
		t.Errorf("PURL = %q, want %q", parsedSpec.PURL, wantSpecPURL)
	}

	// 4. Raw PURL passed directly into URN: urn:tei:purl:pkg:maven/org.apache/log4j@2.24.3
	rawURN := "urn:tei:purl:pkg:maven/org.apache/log4j@2.24.3"
	parsedRaw, err := ParseTEI(rawURN)
	if err != nil {
		t.Fatalf("ParseTEI(%q) failed: %v", rawURN, err)
	}
	if parsedRaw.PURL != "pkg:maven/org.apache/log4j@2.24.3" {
		t.Errorf("PURL = %q, want 'pkg:maven/org.apache/log4j@2.24.3'", parsedRaw.PURL)
	}

	// 5. UUID type TEI: tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1
	uuidTEI := "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
	parsedUUID, err := ParseTEI(uuidTEI)
	if err != nil {
		t.Fatalf("ParseTEI(uuidTEI) failed: %v", err)
	}
	if parsedUUID.UUID != "d4d9f54a-abcf-11ee-ac79-1a52914d44b1" {
		t.Errorf("UUID = %q, want 'd4d9f54a-abcf-11ee-ac79-1a52914d44b1'", parsedUUID.UUID)
	}
}

func TestParseTEI_Invalid(t *testing.T) {
	invalidCases := []string{
		"",
		"http://example.com",
		"tei://incomplete",
		"tei://domain/purl/",
		"urn:tei:",
		"urn:tei:unknown",
		"tei://example.com/uuid/not-a-valid-uuid",
	}

	for _, tc := range invalidCases {
		_, err := ParseTEI(tc)
		if err == nil {
			t.Errorf("expected error for ParseTEI(%q), got nil", tc)
		}
	}
}

func TestCleanPURL_PreservesPlusAndCanonicalEncoding(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "go +incompatible version",
			in:   "pkg:golang/github.com/docker/docker@v20.10.0+incompatible",
			want: "pkg:golang/github.com/docker/docker@v20.10.0+incompatible",
		},
		{
			name: "debian package with ++ in name",
			in:   "pkg:deb/debian/libstdc++6@12.2.0-14",
			want: "pkg:deb/debian/libstdc++6@12.2.0-14",
		},
		{
			name: "semver build metadata",
			in:   "pkg:npm/foo@1.0.0+build.1",
			want: "pkg:npm/foo@1.0.0+build.1",
		},
		{
			name: "scoped npm purl keeps canonical %40",
			in:   "  pkg:npm/%40types/node@20.0.0  ",
			want: "pkg:npm/%40types/node@20.0.0",
		},
		{
			name: "percent-encoded purl decodes %2B without turning + into space",
			in:   "pkg%3Agolang%2Fgithub.com%2Fdocker%2Fdocker%40v20.10.0%2Bincompatible",
			want: "pkg:golang/github.com/docker/docker@v20.10.0+incompatible",
		},
		{
			name: "percent-encoded purl with literal +",
			in:   "pkg%3Adeb%2Fdebian%2Flibstdc++6%4012.2.0-14",
			want: "pkg:deb/debian/libstdc++6@12.2.0-14",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CleanPURL(tc.in); got != tc.want {
				t.Errorf("CleanPURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseTEI_PreservesPlusAndCanonicalPURL(t *testing.T) {
	cases := []struct {
		name string
		tei  string
		want string
	}{
		{
			name: "urn raw deb ++",
			tei:  "urn:tei:purl:pkg:deb/debian/libstdc++6@12.2.0-14",
			want: "pkg:deb/debian/libstdc++6@12.2.0-14",
		},
		{
			name: "uri percent-encoded +incompatible",
			tei:  "tei://example.com/purl/pkg%3Agolang%2Fgithub.com%2Fdocker%2Fdocker%40v20.10.0%2Bincompatible",
			want: "pkg:golang/github.com/docker/docker@v20.10.0+incompatible",
		},
		{
			name: "urn raw scoped npm keeps %40",
			tei:  "urn:tei:purl:pkg:npm/%40types/node@20.0.0",
			want: "pkg:npm/%40types/node@20.0.0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseTEI(tc.tei)
			if err != nil {
				t.Fatalf("ParseTEI(%q) failed: %v", tc.tei, err)
			}
			if parsed.PURL != tc.want {
				t.Errorf("ParseTEI(%q).PURL = %q, want %q", tc.tei, parsed.PURL, tc.want)
			}
		})
	}
}

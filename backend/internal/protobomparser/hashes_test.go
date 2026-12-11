package protobomparser

import (
	"reflect"
	"testing"
)

func TestParse_PackageHashesKeepStrongestChecksum(t *testing.T) {
	spdxJSON := []byte(`{
		"spdxVersion": "SPDX-2.3",
		"dataLicense": "CC0-1.0",
		"SPDXID": "SPDXRef-DOCUMENT",
		"name": "hash-doc",
		"documentNamespace": "https://example.com/hash",
		"creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
		"packages": [
			{"SPDXID": "SPDXRef-Package-foo", "name": "foo", "versionInfo": "1.0.0",
			 "downloadLocation": "NOASSERTION",
			 "checksums": [
				{"algorithm": "SHA1", "checksumValue": "aaaa"},
				{"algorithm": "SHA256", "checksumValue": "bbbb"}
			 ]}
		]
	}`)

	result, err := Parse(spdxJSON, "hash.spdx.json", "h")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"sha256:bbbb"}
	if got := result.Packages.PackageHashes; !reflect.DeepEqual(got, want) {
		t.Errorf("PackageHashes = %v, want %v", got, want)
	}
}

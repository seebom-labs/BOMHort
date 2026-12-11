package spdx

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse_PackageHashesKeepStrongestChecksum(t *testing.T) {
	doc := `{
		"spdxVersion": "SPDX-2.3",
		"name": "hash-test",
		"documentNamespace": "https://example.com/hash-test",
		"creationInfo": {"created": "2025-01-01T00:00:00Z", "creators": ["Tool: test"]},
		"packages": [
			{"SPDXID": "SPDXRef-A", "name": "lodash", "versionInfo": "4.17.21",
			 "checksums": [
				{"algorithm": "SHA1", "checksumValue": "AAAA"},
				{"algorithm": "SHA512", "checksumValue": "BBBB"}
			 ],
			 "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
				"referenceLocator": "pkg:npm/lodash@4.17.21"}]},
			{"SPDXID": "SPDXRef-B", "name": "nohash", "versionInfo": "1.0", "externalRefs": []}
		],
		"relationships": []
	}`

	result, err := Parse(strings.NewReader(doc), "hash.json", "h")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"sha512:bbbb", ""}
	if got := result.Packages.PackageHashes; !reflect.DeepEqual(got, want) {
		t.Errorf("PackageHashes = %v, want %v", got, want)
	}
}

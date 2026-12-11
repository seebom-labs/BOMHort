package cyclonedx

import (
	"reflect"
	"testing"
)

func TestParse_PackageHashesKeepStrongestHash(t *testing.T) {
	doc := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"version": 1,
		"metadata": {"timestamp": "2024-01-15T10:30:00Z"},
		"components": [
			{"type": "library", "bom-ref": "a", "name": "requests", "version": "2.31.0",
			 "purl": "pkg:pypi/requests@2.31.0",
			 "hashes": [{"alg": "MD5", "content": "11"}, {"alg": "SHA-256", "content": "22"}]},
			{"type": "library", "bom-ref": "b", "name": "plain", "version": "1.0"}
		]
	}`)

	result, err := Parse(doc, "hash.cdx.json", "h")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"sha256:22", ""}
	if got := result.Packages.PackageHashes; !reflect.DeepEqual(got, want) {
		t.Errorf("PackageHashes = %v, want %v", got, want)
	}
}

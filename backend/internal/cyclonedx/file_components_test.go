package cyclonedx

import (
	"reflect"
	"testing"
)

// Syft lists every catalogued file of an image as a component of type "file".
// They are not packages: they are skipped, the remaining packages keep
// contiguous indices, and edges from or to a file are dropped (#662).
func TestParse_FileComponentsAreSkipped(t *testing.T) {
	cdxJSON := []byte(`{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata": {"component": {"type": "container", "bom-ref": "img", "name": "alpine", "version": "3.21"}},
		"components": [
			{"type": "library", "bom-ref": "a", "name": "musl", "version": "1.2.5-r9", "purl": "pkg:apk/alpine/musl@1.2.5-r9"},
			{"type": "file", "bom-ref": "f1", "name": "/bin/busybox"},
			{"type": "library", "bom-ref": "b", "name": "busybox", "version": "1.37.0-r14", "purl": "pkg:apk/alpine/busybox@1.37.0-r14"},
			{"type": "file", "bom-ref": "f2", "name": "/etc/alpine-release"}
		],
		"dependencies": [
			{"ref": "img", "dependsOn": ["a", "f1"]},
			{"ref": "a", "dependsOn": ["f1", "b"]},
			{"ref": "f1", "dependsOn": ["b"]}
		]
	}`)

	res, err := Parse(cdxJSON, "t.cdx.json", "h")
	if err != nil {
		t.Fatal(err)
	}
	p := res.Packages
	if got, want := p.PackageNames, []string{"musl", "busybox"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("PackageNames = %v, want %v", got, want)
	}
	if got, want := p.PackagePURLs, []string{"pkg:apk/alpine/musl@1.2.5-r9", "pkg:apk/alpine/busybox@1.37.0-r14"}; !reflect.DeepEqual(got, want) {
		t.Errorf("PackagePURLs = %v, want %v", got, want)
	}
	if got, want := p.PackageSPDXIDs, []string{"a", "b"}; !reflect.DeepEqual(got, want) {
		t.Errorf("PackageSPDXIDs = %v, want %v", got, want)
	}
	if len(p.PackageVersions) != 2 || len(p.PackageLicenses) != 2 {
		t.Errorf("parallel arrays out of step: %d versions, %d licenses", len(p.PackageVersions), len(p.PackageLicenses))
	}
	if got, want := p.DirectIndices, []uint32{0}; !reflect.DeepEqual(got, want) {
		t.Errorf("DirectIndices = %v, want %v", got, want)
	}
	// Only musl→busybox remains; both edges touching /bin/busybox are gone.
	if got, want := p.RelSourceIndices, []uint32{0}; !reflect.DeepEqual(got, want) {
		t.Errorf("RelSourceIndices = %v, want %v", got, want)
	}
	if got, want := p.RelTargetIndices, []uint32{1}; !reflect.DeepEqual(got, want) {
		t.Errorf("RelTargetIndices = %v, want %v", got, want)
	}
}

package protobomparser

import (
	"testing"
)

// protobom reads SPDX files and CycloneDX components of type "file" as file
// nodes. They are not packages and must not reach sbom_packages (#662).
func TestParse_FileNodesAreSkipped(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{"SPDX 2.3 files", `{
			"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
			"name": "alpine", "documentNamespace": "https://example.com/alpine",
			"creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: syft-1.57.2"]},
			"packages": [
				{"SPDXID": "SPDXRef-Package-musl", "name": "musl", "versionInfo": "1.2.5-r9", "downloadLocation": "NOASSERTION",
				 "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:apk/alpine/musl@1.2.5-r9"}]},
				{"SPDXID": "SPDXRef-Package-busybox", "name": "busybox", "versionInfo": "1.37.0-r14", "downloadLocation": "NOASSERTION",
				 "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:apk/alpine/busybox@1.37.0-r14"}]}
			],
			"files": [
				{"SPDXID": "SPDXRef-File-busybox", "fileName": "/bin/busybox", "checksums": [{"algorithm": "SHA1", "checksumValue": "0000000000000000000000000000000000000000"}]}
			],
			"relationships": [
				{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-musl"},
				{"spdxElementId": "SPDXRef-Package-busybox", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-File-busybox"},
				{"spdxElementId": "SPDXRef-Package-musl", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Package-busybox"}
			]
		}`},
		{"CycloneDX file components", `{
			"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
			"metadata": {"component": {"type": "container", "bom-ref": "img", "name": "alpine", "version": "3.21"}},
			"components": [
				{"type": "library", "bom-ref": "a", "name": "musl", "version": "1.2.5-r9", "purl": "pkg:apk/alpine/musl@1.2.5-r9"},
				{"type": "file", "bom-ref": "f1", "name": "/bin/busybox"},
				{"type": "library", "bom-ref": "b", "name": "busybox", "version": "1.37.0-r14", "purl": "pkg:apk/alpine/busybox@1.37.0-r14"}
			],
			"dependencies": [
				{"ref": "a", "dependsOn": ["f1", "b"]},
				{"ref": "f1", "dependsOn": ["b"]}
			]
		}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Parse([]byte(tt.doc), "t.json", "h")
			if err != nil {
				t.Fatal(err)
			}
			p := res.Packages
			// protobom keeps a CycloneDX metadata.component as a root node;
			// that is unchanged. Only the file must be gone.
			for _, name := range p.PackageNames {
				if name == "/bin/busybox" {
					t.Errorf("file stored as package: %v", p.PackageNames)
				}
			}
			n := len(p.PackageNames)
			if len(p.PackagePURLs) != n || len(p.PackageSPDXIDs) != n || len(p.PackageVersions) != n || len(p.PackageLicenses) != n {
				t.Fatalf("parallel arrays out of step: names %d, purls %d, ids %d, versions %d, licenses %d",
					n, len(p.PackagePURLs), len(p.PackageSPDXIDs), len(p.PackageVersions), len(p.PackageLicenses))
			}
			// Every edge points inside the package arrays, none touches the
			// file, and musl→busybox survives.
			kept := false
			for i := range p.RelSourceIndices {
				s, d := p.RelSourceIndices[i], p.RelTargetIndices[i]
				if int(s) >= n || int(d) >= n {
					t.Fatalf("edge %d→%d out of range for %d packages", s, d, n)
				}
				if p.PackageNames[s] == "musl" && p.PackageNames[d] == "busybox" {
					kept = true
				}
			}
			if !kept {
				t.Errorf("musl→busybox edge missing (names %v, edges %v→%v)", p.PackageNames, p.RelSourceIndices, p.RelTargetIndices)
			}
		})
	}
}

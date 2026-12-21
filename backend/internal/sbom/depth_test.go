package sbom

import (
	"reflect"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
)

func TestParse_SPDXDepthsFromDescribedRoot(t *testing.T) {
	spdxJSON := `{
		"spdxVersion": "SPDX-2.3",
		"SPDXID": "SPDXRef-DOCUMENT",
		"name": "app",
		"documentNamespace": "https://example.com/app",
		"creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
		"packages": [
			{"SPDXID": "SPDXRef-lib-b", "name": "lib-b", "versionInfo": "1.0", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/lib-b@1.0"}]},
			{"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "2.0", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/app@2.0"}]},
			{"SPDXID": "SPDXRef-lib-a", "name": "lib-a", "versionInfo": "1.0", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/lib-a@1.0"}]},
			{"SPDXID": "SPDXRef-lib-c", "name": "lib-c", "versionInfo": "1.0", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/lib-c@1.0"}]}
		],
		"relationships": [
			{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-app"},
			{"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-lib-a"},
			{"spdxElementId": "SPDXRef-lib-b", "relationshipType": "DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-lib-a"}
		]
	}`

	result, err := Parse(strings.NewReader(spdxJSON), "app.spdx.json", "h", false)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	p := result.Packages
	if len(p.PackageDepths) != len(p.PackageNames) {
		t.Fatalf("depths not parallel: %d vs %d", len(p.PackageDepths), len(p.PackageNames))
	}
	byName := map[string]uint16{}
	for i, n := range p.PackageNames {
		byName[n] = p.PackageDepths[i]
	}
	want := map[string]uint16{"app": 0, "lib-a": 1, "lib-b": 2, "lib-c": depgraph.Unknown}
	if !reflect.DeepEqual(byName, want) {
		t.Fatalf("depths by name = %v, want %v", byName, want)
	}
}

func TestParse_CycloneDXDepthsFromMetadataComponent(t *testing.T) {
	cdxJSON := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": {
			"timestamp": "2024-01-01T00:00:00Z",
			"component": {"type": "application", "bom-ref": "root", "name": "my-app", "version": "1.0.0"}
		},
		"components": [
			{"type": "library", "bom-ref": "a", "name": "a", "version": "1", "purl": "pkg:npm/a@1"},
			{"type": "library", "bom-ref": "b", "name": "b", "version": "1", "purl": "pkg:npm/b@1"},
			{"type": "library", "bom-ref": "c", "name": "c", "version": "1", "purl": "pkg:npm/c@1"}
		],
		"dependencies": [
			{"ref": "root", "dependsOn": ["a"]},
			{"ref": "a", "dependsOn": ["b"]}
		]
	}`

	result, err := Parse(strings.NewReader(cdxJSON), "app.cdx.json", "h", false)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	want := []uint16{1, 2, depgraph.Unknown}
	if !reflect.DeepEqual(result.Packages.PackageDepths, want) {
		t.Fatalf("depths = %v, want %v", result.Packages.PackageDepths, want)
	}
	// The root is not part of the component array and must not create a
	// phantom relationship.
	for _, src := range result.Packages.RelSourceIndices {
		if int(src) >= len(result.Packages.PackageNames) {
			t.Fatalf("relationship source %d out of range", src)
		}
	}
}

func TestParse_OrdinaryCycloneDXProvidesDepths(t *testing.T) {
	raw := `{"bomFormat":"CycloneDX","specVersion":"1.6",
		"metadata":{"component":{"type":"application","bom-ref":"root","name":"app"}},
		"components":[{"type":"library","bom-ref":"provider","name":"provider"},
			{"type":"library","bom-ref":"provided","name":"provided"}],
		"dependencies":[{"ref":"root","provides":["provider"]},{"ref":"provider","provides":["provided"]}]}`
	result, err := Parse(strings.NewReader(raw), "app.cdx.json", "h", false)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result.Packages.RelTypes, []string{"PROVIDES"}) ||
		!reflect.DeepEqual(result.Packages.PackageDepths, []uint16{1, 2}) {
		t.Fatalf("relationships/depths = %v/%v", result.Packages.RelTypes, result.Packages.PackageDepths)
	}
}

func TestParse_NoGraphLeavesDepthsUnknown(t *testing.T) {
	cdxJSON := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": {"timestamp": "2024-01-01T00:00:00Z"},
		"components": [
			{"type": "library", "bom-ref": "a", "name": "a", "version": "1", "purl": "pkg:npm/a@1"},
			{"type": "library", "bom-ref": "b", "name": "b", "version": "1", "purl": "pkg:npm/b@1"}
		]
	}`
	result, err := Parse(strings.NewReader(cdxJSON), "flat.cdx.json", "h", false)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	for i, d := range result.Packages.PackageDepths {
		if d != depgraph.Unknown {
			t.Fatalf("package %d: depth %d, want Unknown (no graph)", i, d)
		}
	}
}

func TestParse_CryptoGraphDepths(t *testing.T) {
	tests := []struct {
		name, metadata, components, dependencies string
		want                                     []uint16
		sources, targets                         []uint32
	}{
		{
			name:     "shortest paths through crypto and software",
			metadata: `"component":{"type":"application","bom-ref":"root","name":"app"}`,
			components: `{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
					{"type":"library","bom-ref":"lib","name":"lib","purl":"pkg:generic/lib@1"},
					{"type":"library","bom-ref":"nested","name":"nested","purl":"pkg:generic/nested@1"},
					{"type":"library","bom-ref":"direct","name":"direct"},
					{"type":"library","bom-ref":"tail","name":"tail"},
					{"type":"library","bom-ref":"orphan","name":"orphan"}`,
			dependencies: `{"ref":"root","dependsOn":["crypto","direct","missing"]},
					{"ref":"crypto","dependsOn":["lib"]},{"ref":"lib","dependsOn":["nested","tail","crypto"]},
					{"ref":"direct","dependsOn":["nested"]}`,
			want: []uint16{2, 2, 1, 3, depgraph.Unknown}, sources: []uint32{0, 0, 2}, targets: []uint32{1, 3, 1},
		},
		{
			name:     "explicit root repeated in components",
			metadata: `"component":{"type":"application","bom-ref":"root","name":"app"}`,
			components: `{"type":"application","bom-ref":"root","name":"app"},
					{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
					{"type":"library","bom-ref":"lib","name":"lib"}`,
			dependencies: `{"ref":"root","dependsOn":["crypto"]},{"ref":"crypto","dependsOn":["lib"]}`,
			want:         []uint16{0, 2},
		},
		{
			name:     "explicit root without a dependency entry infers the declared software graph",
			metadata: `"component":{"type":"application","bom-ref":"root","name":"app"}`,
			components: `{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
					{"type":"library","bom-ref":"lib","name":"lib"},{"type":"library","bom-ref":"nested","name":"nested"}`,
			dependencies: `{"ref":"lib","dependsOn":["nested"]}`,
			want:         []uint16{0, 1}, sources: []uint32{0}, targets: []uint32{1},
		},
		{
			name: "missing root uses full graph fallback",
			components: `{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
					{"type":"library","bom-ref":"lib","name":"lib"},{"type":"library","bom-ref":"nested","name":"nested"}`,
			dependencies: `{"ref":"crypto","dependsOn":["lib"]},{"ref":"lib","dependsOn":["nested"]}`,
			want:         []uint16{1, 2}, sources: []uint32{0}, targets: []uint32{1},
		},
		{
			name: "missing root with ambiguous graph",
			components: `{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
					{"type":"library","bom-ref":"lib","name":"lib"},{"type":"library","bom-ref":"other","name":"other"}`,
			dependencies: `{"ref":"crypto","dependsOn":["lib"]},{"ref":"other","dependsOn":["lib"]}`,
			want:         []uint16{depgraph.Unknown, depgraph.Unknown}, sources: []uint32{1}, targets: []uint32{0},
		},
		{
			name:         "nested crypto under metadata root",
			metadata:     `"component":{"type":"application","bom-ref":"root","name":"app","components":[{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA","cryptoProperties":{"assetType":"algorithm"},"components":[{"type":"library","bom-ref":"lib","name":"lib"}]}]}`,
			dependencies: `{"ref":"root","dependsOn":["crypto"]},{"ref":"crypto","dependsOn":["lib"]}`,
			want:         []uint16{2},
		},
		{
			name: "missing graph",
			components: `{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
					{"type":"library","bom-ref":"lib","name":"lib"}`,
			want: []uint16{depgraph.Unknown},
		},
		{
			name:         "no crypto preserves inferred root behavior",
			metadata:     `"component":{"type":"application","bom-ref":"root","name":"app"}`,
			components:   `{"type":"library","bom-ref":"lib","name":"lib"},{"type":"library","bom-ref":"nested","name":"nested"}`,
			dependencies: `{"ref":"lib","dependsOn":["nested"]}`,
			want:         []uint16{0, 1}, sources: []uint32{0}, targets: []uint32{1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{` + tt.metadata +
				`},"components":[` + tt.components + `],"dependencies":[` + tt.dependencies + `]}`
			result, err := Parse(strings.NewReader(raw), "app.json", "", false)
			if err != nil {
				t.Fatal(err)
			}
			p := result.Packages
			if !reflect.DeepEqual(p.PackageDepths, tt.want) {
				t.Errorf("depths = %v, want %v", p.PackageDepths, tt.want)
			}
			if !reflect.DeepEqual(p.RelSourceIndices, tt.sources) || !reflect.DeepEqual(p.RelTargetIndices, tt.targets) {
				t.Errorf("relationships = %v -> %v, want %v -> %v", p.RelSourceIndices, p.RelTargetIndices, tt.sources, tt.targets)
			}
		})
	}
}

func TestParse_CryptoDepthThroughNestedServices(t *testing.T) {
	raw := `{"bomFormat":"CycloneDX","specVersion":"1.6",
		"metadata":{"component":{"type":"application","bom-ref":"root","name":"app"}},
		"components":[{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
			{"type":"library","bom-ref":"lib","name":"lib"},
			{"type":"library","bom-ref":"nested","name":"nested"},
			{"type":"library","bom-ref":"unreachable","name":"unreachable"}],
		"services":[{"bom-ref":"service","services":[{"bom-ref":"nested-service"}]}],
		"dependencies":[{"ref":"root","dependsOn":["service","undeclared"]},
			{"ref":"service","dependsOn":["crypto"]},{"ref":"crypto","dependsOn":["lib"]},
			{"ref":"lib","dependsOn":["nested"]},{"ref":"nested-service","dependsOn":["nested"]},
			{"ref":"undeclared","dependsOn":["unreachable"]}]}`
	result, err := Parse(strings.NewReader(raw), "app.json", "", false)
	if err != nil {
		t.Fatal(err)
	}
	p := result.Packages
	if want := []uint16{3, 4, depgraph.Unknown}; !reflect.DeepEqual(p.PackageDepths, want) {
		t.Errorf("depths = %v, want %v", p.PackageDepths, want)
	}
	if !reflect.DeepEqual(p.RelSourceIndices, []uint32{0}) || !reflect.DeepEqual(p.RelTargetIndices, []uint32{1}) || len(p.DirectIndices) != 0 {
		t.Errorf("software relationships = %v -> %v, direct = %v", p.RelSourceIndices, p.RelTargetIndices, p.DirectIndices)
	}
}

func TestParse_CryptoDepthThroughNestedServicePath(t *testing.T) {
	raw := `{"bomFormat":"CycloneDX","specVersion":"1.6",
		"metadata":{"component":{"type":"application","bom-ref":"root","name":"app"}},
		"services":[{"bom-ref":"parent","services":[{"bom-ref":"child"}]}],
		"components":[{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
			{"type":"library","bom-ref":"lib","name":"lib"}],
		"dependencies":[{"ref":"root","dependsOn":["parent"]},{"ref":"parent","dependsOn":["child"]},
			{"ref":"child","dependsOn":["crypto"]},{"ref":"crypto","dependsOn":["lib"]}]}`
	result, err := Parse(strings.NewReader(raw), "app.json", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{4}; !reflect.DeepEqual(result.Packages.PackageDepths, want) {
		t.Fatalf("depths = %v, want %v", result.Packages.PackageDepths, want)
	}
}

package cyclonedx

import (
	"reflect"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
)

// The product of a CycloneDX document lives in metadata.component, outside the
// components array. Its dependsOn entry therefore cannot become a relationship
// row (there is no source index) and instead seeds the depth-1 set.
func TestParse_RootDependsOnSeedsDirectIndices(t *testing.T) {
	cdxJSON := []byte(`{
		"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
		"metadata": {"component": {"type": "application", "bom-ref": "app", "name": "my-app", "version": "1.0.0"}},
		"components": [
			{"type": "library", "bom-ref": "a", "name": "a", "version": "1"},
			{"type": "library", "bom-ref": "b", "name": "b", "version": "1"},
			{"type": "library", "bom-ref": "c", "name": "c", "version": "1"}
		],
		"dependencies": [
			{"ref": "app", "dependsOn": ["a", "b", "missing"]},
			{"ref": "a", "dependsOn": ["c"]}
		]
	}`)

	res, err := Parse(cdxJSON, "t.cdx.json", "h")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := res.Packages.DirectIndices, []uint32{0, 1}; !reflect.DeepEqual(got, want) {
		t.Errorf("DirectIndices = %v, want %v (unknown refs dropped)", got, want)
	}
	// Only a→c is a relationship between array members.
	if got, want := res.Packages.RelSourceIndices, []uint32{0}; !reflect.DeepEqual(got, want) {
		t.Errorf("RelSourceIndices = %v, want %v", got, want)
	}
	if got, want := res.Packages.RelTargetIndices, []uint32{2}; !reflect.DeepEqual(got, want) {
		t.Errorf("RelTargetIndices = %v, want %v", got, want)
	}
}

// Some generators repeat the product inside the components array. Then it has
// an index, its dependsOn are ordinary relationships, and nothing is seeded –
// depth derives from the graph itself.
func TestParse_RootInsideComponentsIsOrdinaryRelationship(t *testing.T) {
	cdxJSON := []byte(`{
		"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
		"metadata": {"component": {"type": "application", "bom-ref": "app", "name": "my-app", "version": "1.0.0"}},
		"components": [
			{"type": "application", "bom-ref": "app", "name": "my-app", "version": "1.0.0"},
			{"type": "library", "bom-ref": "a", "name": "a", "version": "1"}
		],
		"dependencies": [{"ref": "app", "dependsOn": ["a"]}]
	}`)

	res, err := Parse(cdxJSON, "t.cdx.json", "h")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Packages.DirectIndices) != 0 {
		t.Errorf("DirectIndices = %v, want none", res.Packages.DirectIndices)
	}
	if got, want := res.Packages.RelSourceIndices, []uint32{0}; !reflect.DeepEqual(got, want) {
		t.Errorf("RelSourceIndices = %v, want %v", got, want)
	}
}

func TestParse_CryptoAmbiguousReferences(t *testing.T) {
	tests := []struct {
		name, metadata, components, services, dependencies string
		depths                                             []uint16
		sources, targets, direct                           []uint32
	}{
		{
			name:     "software crypto collision excludes ambiguous edges",
			metadata: `"component":{"type":"application","bom-ref":"root","name":"app"}`,
			components: `{"type":"library","bom-ref":"same","name":"software"},
				{"type":"cryptographic-asset","bom-ref":"same","name":"RSA"},
				{"type":"library","bom-ref":"good","name":"good"},{"type":"library","bom-ref":"tail","name":"tail"}`,
			dependencies: `{"ref":"root","dependsOn":["same","good"]},{"ref":"same","dependsOn":["tail"]},
				{"ref":"good","dependsOn":["same","tail"]}`,
			depths: []uint16{depgraph.Unknown, 1, 2}, sources: []uint32{1}, targets: []uint32{2}, direct: []uint32{1},
		},
		{
			name:     "ambiguous crypto root prevents fallback and seeds",
			metadata: `"component":{"type":"application","bom-ref":"root","name":"app"}`,
			components: `{"type":"cryptographic-asset","bom-ref":"root","name":"RSA"},
				{"type":"library","bom-ref":"a","name":"a"},{"type":"library","bom-ref":"b","name":"b"}`,
			dependencies: `{"ref":"root","dependsOn":["a"]},{"ref":"a","dependsOn":["b"]}`,
			depths:       []uint16{depgraph.Unknown, depgraph.Unknown}, sources: []uint32{0}, targets: []uint32{1},
		},
		{
			name:     "root software and crypto collision",
			metadata: `"component":{"type":"application","bom-ref":"root","name":"app"}`,
			components: `{"type":"application","bom-ref":"root","name":"app"},
				{"type":"cryptographic-asset","bom-ref":"root","name":"RSA"},{"type":"library","bom-ref":"a","name":"a"}`,
			dependencies: `{"ref":"root","dependsOn":["a"]}`,
			depths:       []uint16{depgraph.Unknown, depgraph.Unknown},
		},
		{
			name:     "metadata crypto root and software collision",
			metadata: `"component":{"type":"cryptographic-asset","bom-ref":"root","name":"RSA"}`,
			components: `{"type":"library","bom-ref":"root","name":"software"},
				{"type":"library","bom-ref":"a","name":"a"}`,
			dependencies: `{"ref":"root","dependsOn":["a"]}`,
			depths:       []uint16{depgraph.Unknown, depgraph.Unknown},
		},
		{
			name:         "metadata crypto root follows service",
			metadata:     `"component":{"type":"cryptographic-asset","bom-ref":"root","name":"RSA"}`,
			components:   `{"type":"library","bom-ref":"lib","name":"lib"}`,
			services:     `{"bom-ref":"service"}`,
			dependencies: `{"ref":"root","dependsOn":["service"]},{"ref":"service","dependsOn":["lib"]}`,
			depths:       []uint16{2},
		},
		{
			name: "duplicate software without root cannot infer fallback",
			components: `{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA"},
				{"type":"library","bom-ref":"same","name":"a"},{"type":"library","bom-ref":"same","name":"b"},
				{"type":"library","bom-ref":"good","name":"good"},{"type":"library","bom-ref":"tail","name":"tail"}`,
			dependencies: `{"ref":"same","dependsOn":["good"]},{"ref":"good","dependsOn":["tail"]}`,
			depths:       []uint16{depgraph.Unknown, depgraph.Unknown, depgraph.Unknown, depgraph.Unknown}, sources: []uint32{2}, targets: []uint32{3},
		},
		{
			name:     "service software collision",
			metadata: `"component":{"type":"application","bom-ref":"root","name":"app"}`,
			components: `{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA"},
				{"type":"library","bom-ref":"service","name":"lib"},{"type":"library","bom-ref":"tail","name":"tail"}`,
			services:     `{"bom-ref":"service"}`,
			dependencies: `{"ref":"root","dependsOn":["service"]},{"ref":"service","dependsOn":["tail"]}`,
			depths:       []uint16{depgraph.Unknown, depgraph.Unknown},
		},
		{
			name: "undeclared source suppresses fallback",
			components: `{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA"},
				{"type":"library","bom-ref":"good","name":"good"},{"type":"library","bom-ref":"tail","name":"tail"}`,
			dependencies: `{"ref":"undeclared","dependsOn":["crypto"]},{"ref":"crypto","dependsOn":["good"]},
				{"ref":"good","dependsOn":["tail"]}`,
			depths: []uint16{depgraph.Unknown, depgraph.Unknown}, sources: []uint32{0}, targets: []uint32{1},
		},
		{
			name: "undeclared target preserves known unique root",
			components: `{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA"},
				{"type":"library","bom-ref":"good","name":"good"},{"type":"library","bom-ref":"tail","name":"tail"}`,
			dependencies: `{"ref":"crypto","dependsOn":["good"]},{"ref":"good","dependsOn":["tail"]},
				{"ref":"tail","dependsOn":["undeclared"]}`,
			depths: []uint16{1, 2}, sources: []uint32{0}, targets: []uint32{1},
		},
		{
			name:     "missing root dependency infers the software graph root",
			metadata: `"component":{"type":"application","bom-ref":"root","name":"app"}`,
			components: `{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA"},
				{"type":"library","bom-ref":"a","name":"a"},{"type":"library","bom-ref":"b","name":"b"}`,
			dependencies: `{"ref":"a","dependsOn":["b"]}`,
			depths:       []uint16{0, 1}, sources: []uint32{0}, targets: []uint32{1},
		},
		{
			name: "duplicate target still suppresses fallback",
			components: `{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA"},
				{"type":"library","bom-ref":"good","name":"good"},{"type":"library","bom-ref":"tail","name":"tail"},
				{"type":"library","bom-ref":"duplicate","name":"first"},{"type":"library","bom-ref":"duplicate","name":"second"}`,
			dependencies: `{"ref":"crypto","dependsOn":["good"]},{"ref":"good","dependsOn":["tail"]},
				{"ref":"tail","dependsOn":["duplicate"]}`,
			depths: []uint16{depgraph.Unknown, depgraph.Unknown, depgraph.Unknown, depgraph.Unknown}, sources: []uint32{0}, targets: []uint32{1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{` + tt.metadata +
				`},"components":[` + tt.components + `],"services":[` + tt.services + `],"dependencies":[` + tt.dependencies + `]}`
			result, err := Parse([]byte(raw), "app.json", "")
			if err != nil {
				t.Fatal(err)
			}
			p := result.Packages
			if !reflect.DeepEqual(p.PackageDepths, tt.depths) || !reflect.DeepEqual(p.RelSourceIndices, tt.sources) ||
				!reflect.DeepEqual(p.RelTargetIndices, tt.targets) || !reflect.DeepEqual(p.DirectIndices, tt.direct) {
				t.Errorf("depths %v, edges %v -> %v, direct %v; want %v, %v -> %v, %v",
					p.PackageDepths, p.RelSourceIndices, p.RelTargetIndices, p.DirectIndices,
					tt.depths, tt.sources, tt.targets, tt.direct)
			}
		})
	}
}

func TestParse_ProvidesRelationships(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",
		"metadata":{"component":{"type":"application","bom-ref":"root","name":"app"}},
		"components":[{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA"},
			{"type":"library","bom-ref":"provider","name":"provider"},
			{"type":"library","bom-ref":"provided","name":"provided"}],
		"dependencies":[{"ref":"root","provides":["provider"]},{"ref":"provider","provides":["provided"]}]}`)
	result, err := Parse(raw, "app.json", "")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result.Packages.DirectIndices, []uint32{0}) ||
		!reflect.DeepEqual(result.Packages.PackageDepths, []uint16{1, 2}) {
		t.Fatalf("direct indices/depths = %v/%v", result.Packages.DirectIndices, result.Packages.PackageDepths)
	}
	if !reflect.DeepEqual(result.Packages.RelTypes, []string{"PROVIDES"}) ||
		!reflect.DeepEqual(result.Packages.RelSourceIndices, []uint32{0}) ||
		!reflect.DeepEqual(result.Packages.RelTargetIndices, []uint32{1}) {
		t.Fatalf("relationships = %v %v -> %v", result.Packages.RelTypes, result.Packages.RelSourceIndices, result.Packages.RelTargetIndices)
	}
}

func TestParse_NoCryptoKeepsLegacyReferencesAndIgnoresServices(t *testing.T) {
	raw := `{"bomFormat":"CycloneDX","specVersion":"1.6",
		"metadata":{"component":{"type":"application","bom-ref":"root","name":"app"}},
		"components":[{"type":"library","bom-ref":"same","name":"first"},
			{"type":"library","bom-ref":"same","name":"second"}],
		"services":"ignored","dependencies":[{"ref":"root","dependsOn":["same"]}]}`
	result, err := Parse([]byte(raw), "app.json", "")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result.Packages.DirectIndices, []uint32{1}) || result.Packages.PackageDepths != nil {
		t.Fatalf("legacy indices/depths = %v / %v", result.Packages.DirectIndices, result.Packages.PackageDepths)
	}
}

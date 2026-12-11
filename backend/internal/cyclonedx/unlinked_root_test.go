package cyclonedx

import (
	"reflect"
	"testing"
)

// Syft gives metadata.component no dependencies entry (#776). With several
// packages at the top of the graph, the ones nothing depends on become the
// direct seeds; with a single one, depgraph keeps picking it as the root.
func TestParse_UnlinkedRootDirectIndices(t *testing.T) {
	const components = `"components": [
		{"bom-ref": "a", "type": "library", "name": "apk-tools", "version": "2.14.6-r3"},
		{"bom-ref": "b", "type": "library", "name": "musl", "version": "1.2.5-r9"},
		{"bom-ref": "c", "type": "library", "name": "busybox-binsh", "version": "1.37.0-r14"},
		{"bom-ref": "d", "type": "library", "name": "alpine-keys", "version": "2.5-r0"}
	]`
	tests := []struct {
		name string
		deps string
		want []uint32
	}{
		{
			name: "several top-level packages, no entry for the product",
			deps: `[{"ref": "a", "dependsOn": ["b"]}, {"ref": "c", "dependsOn": ["b"]}]`,
			want: []uint32{0, 2, 3},
		},
		{
			name: "one top-level package, no entry for the product",
			deps: `[{"ref": "a", "dependsOn": ["b", "c"]}]`,
			want: nil,
		},
		{
			name: "product lists its direct dependencies",
			deps: `[{"ref": "img", "dependsOn": ["a"]}, {"ref": "a", "dependsOn": ["b"]}, {"ref": "c", "dependsOn": ["b"]}]`,
			want: []uint32{0},
		},
		{
			name: "no dependency graph",
			deps: `[]`,
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := `{"bomFormat": "CycloneDX", "specVersion": "1.6",
				"metadata": {"component": {"bom-ref": "img", "type": "container", "name": "alpine", "version": "3.21"}},
				` + components + `, "dependencies": ` + tt.deps + `}`
			res, err := Parse([]byte(doc), "unlinked.cdx.json", "hash")
			if err != nil {
				t.Fatal(err)
			}
			if got := res.Packages.DirectIndices; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("DirectIndices = %v, want %v", got, tt.want)
			}
		})
	}
}

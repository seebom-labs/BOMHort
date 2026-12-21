package protobomparser

import (
	_ "embed"
	"testing"

	"github.com/protobom/protobom/pkg/formats"
)

//go:embed testdata/demo-app.spdx3.json
var demoSPDX3Corpus []byte

// FuzzParse ensures the protobom parser never panics on arbitrary or malformed input.
func FuzzParse(f *testing.F) {
	// Seed corpus: valid minimal SPDX 3.0 document
	if len(demoSPDX3Corpus) > 0 {
		f.Add(demoSPDX3Corpus)
	}

	// Minimal valid formats supported by protobom
	f.Add([]byte(`{
		"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
		"@graph": [
			{
				"type": "SpdxDocument",
				"spdxId": "urn:spdx:doc-1",
				"name": "fuzz-doc",
				"creationInfo": {
					"created": "2024-01-01T00:00:00Z"
				}
			}
		]
	}`))

	// Malformed, edge case, and empty seeds
	f.Add([]byte(``))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"}`))
	f.Add([]byte(`{"@graph": [null, {}]}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT"}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Must never panic — returning an error is acceptable
		_, _ = Parse(data, "fuzz.spdx3.json", "fakehash", formats.EmptyFormat)
	})
}

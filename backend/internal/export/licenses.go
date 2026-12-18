// Package export writes BOMHort's enrichment back into an ingested SBOM (#255).
//
// The original is patched as JSON rather than re-serialised through protobom:
// a protobom v0.7.0 round trip drops SPDX annotations, CycloneDX license
// acknowledgements, evidence, compositions and metadata properties, the very
// fields enrichment lives next to. Only the object key order changes.
package export

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type resolvedLicense struct{ license, source string }

// HasResolvedLicenses reports whether EnrichLicenses could fill anything.
func HasResolvedLicenses(p *models.SBOMPackages) bool {
	return len(resolvedLicenses(p)) > 0
}

// resolvedLicenses returns, keyed by SPDXID / bom-ref, the licenses BOMHort
// found for packages whose SBOM stated none. A license the SBOM declared
// itself, even one BOMHort normalised, is not enrichment and is left out.
func resolvedLicenses(p *models.SBOMPackages) map[string]resolvedLicense {
	out := make(map[string]resolvedLicense)
	for i, id := range p.PackageSPDXIDs {
		if id == "" || i >= len(p.PackageLicenses) || i >= len(p.PackageLicenseSources) {
			continue
		}
		lic, src := p.PackageLicenses[i], p.PackageLicenseSources[i]
		base, _, _ := strings.Cut(src, "+")
		if lic == "" || lic == "NOASSERTION" || lic == "NONE" || src == "" || base == license.SourceDeclared {
			continue
		}
		out[id] = resolvedLicense{lic, src}
	}
	return out
}

// EnrichLicenses fills the license of every package the original SBOM left
// without one. A license the original states always wins, so nothing it
// asserts is overwritten. It returns the number of packages filled; with 0,
// or for a format it does not patch (SPDX 3, in-toto, XML), raw is returned
// unchanged.
func EnrichLicenses(raw []byte, p *models.SBOMPackages) ([]byte, int) {
	resolved := resolvedLicenses(p)
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if len(resolved) == 0 || dec.Decode(&doc) != nil {
		return raw, 0
	}
	var n int
	if v, _ := doc["spdxVersion"].(string); strings.HasPrefix(v, "SPDX-2.") {
		n = enrichSPDX(doc, resolved, p.IngestedAt)
	} else if f, _ := doc["bomFormat"].(string); f == "CycloneDX" {
		n = enrichCycloneDX(doc, resolved)
	}
	if n == 0 {
		return raw, 0
	}
	// Encoding values that came out of the decoder cannot fail.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(doc)
	return buf.Bytes(), n
}

// enrichSPDX writes the license to licenseConcluded, the SPDX 2.x field for a
// license someone other than the package author determined, and records the
// source in an annotation dated at ingestion, when the license was resolved.
func enrichSPDX(doc map[string]any, resolved map[string]resolvedLicense, at time.Time) int {
	pkgs, _ := doc["packages"].([]any)
	n := 0
	for _, item := range pkgs {
		pkg, _ := item.(map[string]any)
		id, _ := pkg["SPDXID"].(string)
		r, ok := resolved[id]
		cur, _ := pkg["licenseConcluded"].(string)
		if !ok || cur != "" && cur != "NOASSERTION" {
			continue
		}
		pkg["licenseConcluded"] = r.license
		notes, _ := pkg["annotations"].([]any)
		pkg["annotations"] = append(notes, map[string]any{
			"annotationDate": at.UTC().Format(time.RFC3339),
			"annotationType": "OTHER",
			"annotator":      "Tool: BOMHort",
			"comment":        "licenseConcluded resolved by BOMHort (source: " + r.source + ")",
		})
		n++
	}
	return n
}

// enrichCycloneDX adds the license as an expression, marked "concluded" on
// CycloneDX 1.6 and later (earlier schemas reject the acknowledgement field),
// plus a bomhort:license:source property.
func enrichCycloneDX(doc map[string]any, resolved map[string]resolvedLicense) int {
	var major, minor int
	spec, _ := doc["specVersion"].(string)
	_, _ = fmt.Sscanf(spec, "%d.%d", &major, &minor)
	acknowledge := major > 1 || major == 1 && minor >= 6
	n := 0
	var walk func([]any)
	walk = func(comps []any) {
		for _, item := range comps {
			comp, _ := item.(map[string]any)
			ref, _ := comp["bom-ref"].(string)
			cur, _ := comp["licenses"].([]any)
			if r, ok := resolved[ref]; ok && len(cur) == 0 {
				lic := map[string]any{"expression": r.license}
				if acknowledge {
					lic["acknowledgement"] = "concluded"
				}
				comp["licenses"] = []any{lic}
				props, _ := comp["properties"].([]any)
				comp["properties"] = append(props, map[string]any{"name": "bomhort:license:source", "value": r.source})
				n++
			}
			children, _ := comp["components"].([]any)
			walk(children)
		}
	}
	comps, _ := doc["components"].([]any)
	walk(comps)
	if meta, _ := doc["metadata"].(map[string]any); meta != nil {
		if root, _ := meta["component"].(map[string]any); root != nil {
			children, _ := root["components"].([]any)
			walk(children)
		}
	}
	return n
}

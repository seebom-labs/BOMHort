// Package sbom provides multi-format SBOM parsing with automatic format detection.
// Supported formats: SPDX 2.x JSON (plain + in-toto envelopes), SPDX 3 JSON-LD
// (always via protobom), CycloneDX JSON (plain + in-toto envelopes).
//
// Two parser backends are available:
//   - Built-in (default): Lightweight, high-performance parsers using goccy/go-json.
//   - Protobom (opt-in): Uses github.com/protobom/protobom for broader format support.
//     Enable via SetUseProtobom(true) or the USE_PROTOBOM=true environment variable.
package sbom

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/cyclonedx"
	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
	"github.com/seebom-labs/bomhort/backend/internal/protobomparser"
	"github.com/seebom-labs/bomhort/backend/internal/spdx"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// ParseResult contains the extracted data from an SBOM document, ready for ClickHouse insertion.
type ParseResult struct {
	SBOM            models.SBOM
	Packages        models.SBOMPackages
	CryptoAssets    []cbom.Asset
	CryptoEvidence  cbom.Evidence
	CryptoInspected bool
}

var (
	useProtobom     bool
	useProtobomOnce sync.Once
)

// UseProtobom returns whether the protobom backend is enabled.
func UseProtobom() bool {
	useProtobomOnce.Do(func() {
		if v := os.Getenv("USE_PROTOBOM"); strings.EqualFold(v, "true") || v == "1" {
			useProtobom = true
		}
	})
	return useProtobom
}

// SetUseProtobom enables or disables the protobom backend programmatically.
// Must be called before any Parse() calls for consistent behavior.
func SetUseProtobom(enabled bool) {
	useProtobom = enabled
}

// formatProbe is used to peek at JSON fields for format detection without full parsing.
type formatProbe struct {
	BomFormat   string `json:"bomFormat"`
	SPDXVersion string `json:"spdxVersion"`
	// in-toto envelope detection
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
	// SPDX 3 JSON-LD detection: "@context" is a string or an array of strings.
	Context json.RawMessage `json:"@context"`
}

// isSPDX3Context reports whether a JSON-LD @context value references the
// SPDX 3 context (e.g. "https://spdx.org/rdf/3.0.1/spdx-context.jsonld").
func isSPDX3Context(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return strings.Contains(single, "spdx.org/rdf/3")
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		for _, c := range many {
			if strings.Contains(c, "spdx.org/rdf/3") {
				return true
			}
		}
	}
	return false
}

// Parse reads an SBOM document from a reader, auto-detects the format, and dispatches
// to the appropriate parser. Supported formats:
//   - SPDX JSON (plain documents)
//   - SPDX JSON wrapped in in-toto attestation envelopes
//   - SPDX 3 JSON-LD (@context https://spdx.org/rdf/3.x/...) via protobom
//   - CycloneDX JSON (bomFormat: "CycloneDX", plain or wrapped in in-toto envelopes)
//
// If USE_PROTOBOM=true, all parsing is delegated to protobom for maximum format coverage.
func Parse(r io.Reader, sourceFile, sha256Hash string) (*ParseResult, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read SBOM data: %w", err)
	}
	result, err := dispatch(data, sourceFile, sha256Hash)
	if err != nil {
		return nil, err
	}
	normalizeNPMIdentities(&result.Packages)
	assignDepths(&result.Packages)
	result.SBOM.QualityScore, result.SBOM.QualityFlags = EvaluateQuality(&result.SBOM, &result.Packages)
	return result, nil
}

// assignDepths derives each package's distance from the described product
// (direct vs. transitive) from the relationship graph. Done here, after the
// format-specific parsers unless a parser retained a fuller graph for it.
func assignDepths(p *models.SBOMPackages) {
	if p.PackageDepths == nil {
		p.PackageDepths = depgraph.Compute(len(p.PackageNames),
			p.RelSourceIndices, p.RelTargetIndices, p.RelTypes,
			p.RootIndices, p.DirectIndices)
	}
}

// dispatch routes the raw document to the parser backend for its format.
func dispatch(data []byte, sourceFile, sha256Hash string) (*ParseResult, error) {
	// Detect format by probing JSON fields.
	var probe formatProbe
	_ = json.Unmarshal(data, &probe)

	if probe.BomFormat == "" {
		if innerData, isCDX := unwrapInTotoCycloneDX(probe); isCDX {
			data = innerData
			probe.BomFormat = "CycloneDX"
		}
	}

	if probe.BomFormat == "CycloneDX" {
		if !UseProtobom() {
			parsed, err := cyclonedx.Parse(data, sourceFile, sha256Hash)
			if err != nil {
				return nil, err
			}
			result := &ParseResult{SBOM: parsed.SBOM, Packages: parsed.Packages,
				CryptoEvidence: parsed.CryptoEvidence, CryptoInspected: true}
			if !parsed.NeedsCryptoAnalysis {
				return result, nil
			}
			result.CryptoAssets, result.CryptoEvidence, err = cbom.ExtractDocument(bytes.NewReader(data))
			if err != nil {
				return nil, fmt.Errorf("extract cryptographic assets: %w", err)
			}
			return result, nil
		}
		assets, evidence, err := cbom.ExtractDocument(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("extract cryptographic assets: %w", err)
		}
		var result *ParseResult
		// Protobom does not preserve CBOM assets or their package boundaries.
		if UseProtobom() && len(assets) == 0 {
			result, err = parseWithProtobom(data, sourceFile, sha256Hash)
		} else {
			result, err = parseCycloneDX(data, sourceFile, sha256Hash)
		}
		if err != nil {
			return nil, err
		}
		result.CryptoAssets, result.CryptoInspected = assets, true
		result.CryptoEvidence = evidence
		return result, nil
	}

	if UseProtobom() {
		return parseWithProtobom(data, sourceFile, sha256Hash)
	}

	switch {
	case isSPDX3Context(probe.Context):
		// SPDX 3 is JSON-LD without a spdxVersion field; only protobom understands it.
		return parseWithProtobom(data, sourceFile, sha256Hash)
	case probe.SPDXVersion != "":
		return parseSPDX(data, sourceFile, sha256Hash)
	case probe.PredicateType != "":
		// Remaining in-toto envelopes wrap SPDX documents.
		return parseSPDX(data, sourceFile, sha256Hash)
	default:
		// Fall back to SPDX parser (handles unknown gracefully).
		return parseSPDX(data, sourceFile, sha256Hash)
	}
}

// unwrapInTotoCycloneDX extracts the wrapped CycloneDX predicate bytes from an
// in-toto statement when predicateType or predicate.bomFormat indicates CycloneDX.
func unwrapInTotoCycloneDX(probe formatProbe) ([]byte, bool) {
	if probe.PredicateType == "" || len(probe.Predicate) == 0 {
		return nil, false
	}
	isCDXType := strings.Contains(strings.ToLower(probe.PredicateType), "cyclonedx")
	var inner formatProbe
	if err := json.Unmarshal(probe.Predicate, &inner); err != nil {
		if isCDXType {
			return probe.Predicate, true
		}
		return nil, false
	}
	if inner.BomFormat == "CycloneDX" || isCDXType {
		return probe.Predicate, true
	}
	return nil, false
}

// parseSPDX delegates to the existing SPDX parser.
func parseSPDX(data []byte, sourceFile, sha256Hash string) (*ParseResult, error) {
	result, err := spdx.Parse(bytes.NewReader(data), sourceFile, sha256Hash)
	if err != nil {
		return nil, err
	}
	return &ParseResult{
		SBOM:     result.SBOM,
		Packages: result.Packages,
	}, nil
}

// parseCycloneDX delegates to the CycloneDX parser.
func parseCycloneDX(data []byte, sourceFile, sha256Hash string) (*ParseResult, error) {
	result, err := cyclonedx.Parse(data, sourceFile, sha256Hash)
	if err != nil {
		return nil, err
	}
	return &ParseResult{
		SBOM:     result.SBOM,
		Packages: result.Packages,
	}, nil
}

// parseWithProtobom delegates parsing to the protobom library for maximum format coverage.
// This supports SPDX 2.2/2.3, SPDX 3.0.1, CycloneDX 1.4–1.7, and any future formats protobom adds.
func parseWithProtobom(data []byte, sourceFile, sha256Hash string) (*ParseResult, error) {
	result, err := protobomparser.Parse(data, sourceFile, sha256Hash)
	if err != nil {
		return nil, err
	}
	return &ParseResult{
		SBOM:     result.SBOM,
		Packages: result.Packages,
	}, nil
}

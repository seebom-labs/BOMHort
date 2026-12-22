// Package provenance extracts normalized producer identifiers (k8s_cluster,
// k8s_namespace, k8s_workload_kind, k8s_workload_name, k8s_workload_uid, and
// image) from CycloneDX, SPDX 2.3, SPDX 3.0.1 JSON-LD, and in-toto-wrapped
// SBOM documents (#461).
package provenance

import (
	"strings"

	json "github.com/goccy/go-json"
)

var allowedKeys = map[string]struct{}{
	"k8s_cluster":       {},
	"k8s_namespace":     {},
	"k8s_workload_kind": {},
	"k8s_workload_name": {},
	"k8s_workload_uid":  {},
	"image":             {},
}

// Extract parses raw SBOM JSON bytes (including in-toto attestation envelopes)
// and returns normalized producer identifiers keyed by canonical name.
// When a key appears more than once (e.g., as a plain property and inside
// waybill:identifiers), the later occurrence wins. Returns an empty map if the
// document is not recognized or carries no producer identifiers.
func Extract(raw []byte) map[string]string {
	out := make(map[string]string)

	var probe struct {
		BOMFormat     string          `json:"bomFormat"`
		SPDXVersion   string          `json:"spdxVersion"`
		Context       any             `json:"@context"`
		PredicateType string          `json:"predicateType"`
		Predicate     json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return out
	}

	if probe.PredicateType != "" && len(probe.Predicate) > 0 {
		raw = probe.Predicate
		probe = struct {
			BOMFormat     string          `json:"bomFormat"`
			SPDXVersion   string          `json:"spdxVersion"`
			Context       any             `json:"@context"`
			PredicateType string          `json:"predicateType"`
			Predicate     json.RawMessage `json:"predicate"`
		}{}
		if err := json.Unmarshal(raw, &probe); err != nil {
			return out
		}
	}

	switch {
	case strings.EqualFold(probe.BOMFormat, "CycloneDX"):
		extractCycloneDX(raw, out)
	case strings.HasPrefix(probe.SPDXVersion, "SPDX-"):
		extractSPDX2(raw, out)
	case probe.Context != nil:
		extractSPDX3(raw, out)
	}
	return out
}

func extractCycloneDX(raw []byte, out map[string]string) {
	var doc struct {
		Metadata struct {
			Properties []struct {
				Name  string `json:"name"`
				Value any    `json:"value"`
			} `json:"properties"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	for _, prop := range doc.Metadata.Properties {
		name := strings.TrimSpace(prop.Name)
		val, ok := prop.Value.(string)
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if name == "" || val == "" {
			continue
		}
		if name == "waybill:identifiers" {
			parseWaybillIdentifiers([]byte(val), out)
			continue
		}
		setIfKnown(out, name, val)
	}
}

func extractSPDX2(raw []byte, out map[string]string) {
	var doc struct {
		Annotations []struct {
			Comment string `json:"comment"`
		} `json:"annotations"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}

	for _, ann := range doc.Annotations {
		c := strings.TrimSpace(ann.Comment)
		if c == "" {
			continue
		}
		// waybill-annotation/v1 JSON envelope: {"schema":"waybill-annotation/v1","field":"waybill:identifiers","value":[...]}
		if strings.HasPrefix(c, "{") {
			var env struct {
				Field string          `json:"field"`
				Value json.RawMessage `json:"value"`
			}
			if json.Unmarshal([]byte(c), &env) == nil && env.Field == "waybill:identifiers" {
				parseWaybillIdentifiers(env.Value, out)
			}
			continue
		}
		if k, v, ok := strings.Cut(c, "="); ok {
			setIfKnown(out, k, v)
		}
	}
}

func extractSPDX3(raw []byte, out map[string]string) {
	var doc struct {
		Graph []struct {
			Type               string `json:"type"`
			ExternalIdentifier []struct {
				ExternalIdentifierType string `json:"externalIdentifierType"`
				Identifier             string `json:"identifier"`
				Comment                string `json:"comment"`
			} `json:"externalIdentifier"`
		} `json:"@graph"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}

	for _, el := range doc.Graph {
		if el.Type != "SpdxDocument" {
			continue
		}
		for _, ext := range el.ExternalIdentifier {
			if ext.ExternalIdentifierType != "other" {
				continue
			}
			scheme := strings.TrimSpace(strings.TrimPrefix(ext.Comment, "original-scheme:"))
			setIfKnown(out, scheme, ext.Identifier)
		}
	}
}

func parseWaybillIdentifiers(raw []byte, out map[string]string) {
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return
	}
	for _, item := range items {
		var id struct {
			Scheme string `json:"scheme"`
			Value  any    `json:"value"`
		}
		if json.Unmarshal(item, &id) != nil {
			continue
		}
		val, ok := id.Value.(string)
		if !ok {
			continue
		}
		setIfKnown(out, id.Scheme, val)
	}
}

func setIfKnown(out map[string]string, key, val string) {
	k := strings.TrimSpace(key)
	v := strings.TrimSpace(val)
	if v == "" {
		return
	}
	if _, ok := allowedKeys[k]; ok {
		out[k] = v
	}
}

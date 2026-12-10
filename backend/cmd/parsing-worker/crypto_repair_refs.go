package main

import (
	"encoding/json"
	"fmt"
)

// validateRepairReferences rejects ambiguous identities and dangling graph
// edges; the normal parser intentionally tolerates both for visualization.
func validateRepairReferences(data []byte) error {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("decode repair references: %w", err)
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return fmt.Errorf("decode repair references: %w", err)
	}
	refs := make(map[string]bool)
	var visit func(any) error
	visit = func(value any) error {
		switch v := value.(type) {
		case map[string]any:
			if raw, ok := v["bom-ref"]; ok {
				ref, ok := raw.(string)
				if !ok {
					return fmt.Errorf("non-string bom-ref")
				}
				if ref != "" {
					if refs[ref] {
						return fmt.Errorf("duplicate bom-ref %q", ref)
					}
					refs[ref] = true
				}
			}
			for _, child := range v {
				if err := visit(child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range v {
				if err := visit(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := visit(value); err != nil {
		return err
	}
	var deps []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
		Provides  []string `json:"provides"`
	}
	if raw := doc["dependencies"]; len(raw) != 0 {
		if err := json.Unmarshal(raw, &deps); err != nil {
			return fmt.Errorf("decode repair dependencies: %w", err)
		}
	}
	for _, dep := range deps {
		if dep.Ref == "" || !refs[dep.Ref] {
			return fmt.Errorf("dependency has missing source reference %q", dep.Ref)
		}
		for _, targets := range [][]string{dep.DependsOn, dep.Provides} {
			for _, ref := range targets {
				if ref == "" || !refs[ref] {
					return fmt.Errorf("dependency has missing target reference %q", ref)
				}
			}
		}
	}
	return nil
}

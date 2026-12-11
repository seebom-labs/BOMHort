// Package cryptolibrary matches declared packages against an explicit catalogue.
package cryptolibrary

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
)

//go:embed default.json
var defaultCatalog []byte

type Entry struct {
	Match      string   `json:"match"`
	Name       string   `json:"name"`
	Provides   []string `json:"provides"`
	PQCFrom    string   `json:"pqc_from,omitempty"`
	PQCSource  string   `json:"pqc_source,omitempty"`
	Deprecated bool     `json:"deprecated,omitempty"`
}

type Catalog struct {
	entries map[string]Entry
	keys    []string
}

type Assessment struct {
	Entry
	PQCCapability string `json:"pqc_capability"`
	Reason        string `json:"reason,omitempty"`
}

var identityPattern = regexp.MustCompile(`^pkg:[a-z0-9][a-z0-9.+-]*/[a-z0-9._~+/-]+$`)
var mavenNumericVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,2}$`)

func Default() (*Catalog, error) { return Parse(defaultCatalog) }

// Parse only accepts exact versionless identities, never name substrings.
func Parse(data []byte) (*Catalog, error) {
	var entries []Entry
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode crypto library catalogue: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("crypto library catalogue contains trailing data")
	}
	if entries == nil {
		return nil, fmt.Errorf("crypto library catalogue must be an array")
	}
	catalog := &Catalog{entries: make(map[string]Entry, len(entries))}
	for _, entry := range entries {
		p, ok := advisory.ParsePURL(entry.Match)
		if !ok || !identityPattern.MatchString(entry.Match) || "pkg:"+p.Key() != entry.Match || strings.Contains(entry.Match, "//") || strings.HasSuffix(entry.Match, "/") || strings.TrimSpace(entry.Name) == "" {
			return nil, fmt.Errorf("invalid crypto library identity %q", entry.Match)
		}
		if _, exists := catalog.entries[p.Key()]; exists {
			return nil, fmt.Errorf("duplicate crypto library identity %q", entry.Match)
		}
		if entry.PQCFrom != "" {
			if strings.TrimSpace(entry.PQCSource) == "" {
				return nil, fmt.Errorf("crypto library %q has an unsourced PQC threshold", entry.Match)
			}
			if _, valid := advisory.CompareSemver(entry.PQCFrom, entry.PQCFrom); !valid {
				return nil, fmt.Errorf("crypto library %q has an invalid PQC threshold", entry.Match)
			}
		} else if entry.PQCSource != "" {
			return nil, fmt.Errorf("crypto library %q has a PQC source without a threshold", entry.Match)
		}
		catalog.entries[p.Key()] = entry
		catalog.keys = append(catalog.keys, entry.Match)
	}
	return catalog, nil
}

func (c *Catalog) Keys() []string { return append([]string(nil), c.keys...) }

// Match reports a shipped package, not its runtime use or configuration.
func (c *Catalog) Match(rawPURL, packageVersion string) (Assessment, bool) {
	p, ok := advisory.ParsePURL(rawPURL)
	if !ok {
		return Assessment{}, false
	}
	entry, ok := c.entries[p.Key()]
	if !ok {
		return Assessment{}, false
	}
	result := Assessment{Entry: entry, PQCCapability: "unknown"}
	switch {
	case entry.PQCFrom == "":
		result.Reason = "no verified PQC threshold in catalogue"
	case p.Version() == "" || packageVersion == "":
		result.Reason = "package or PURL version is missing"
	case p.Version() != packageVersion:
		result.Reason = "package and PURL versions differ"
	case p.Type() == "apk" || p.Type() == "deb" || p.Type() == "rpm":
		result.Reason = "distribution versions and backports require separate evidence"
	case p.Type() == "maven" && !mavenNumericVersion.MatchString(p.Version()):
		result.Reason = "qualified Maven versions require separate evidence"
	default:
		order, valid := advisory.CompareSemver(p.Version(), entry.PQCFrom)
		if !valid {
			result.Reason = "version is not comparable"
		} else if order >= 0 {
			result.PQCCapability = "catalogued_capability"
		} else {
			result.Reason = "version is below the catalogued threshold"
		}
	}
	return result, true
}

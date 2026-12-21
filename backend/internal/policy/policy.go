// Package policy loads component-policy.json (#517): operator rules over
// components and their findings, next to license compliance. It defines and
// validates the rules; evaluating them against stored SBOMs is separate.
package policy

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
)

// File is the content of component-policy.json.
type File struct {
	Description string `json:"description,omitempty"`
	Rules       []Rule `json:"rules"`
}

// Rule is violated by a component that matches every condition.
type Rule struct {
	Name       string      `json:"name"`
	Severity   string      `json:"severity"` // fail, warn or info
	Scope      Scope       `json:"scope"`
	Conditions []Condition `json:"conditions"`
}

// Scope limits a rule to matching SBOMs. Empty fields match everything.
type Scope struct {
	Cluster   string `json:"cluster,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Project   string `json:"project,omitempty"`
	Tag       string `json:"tag,omitempty"`
}

// Condition is one typed test. Each condition sets exactly one subject.
type Condition struct {
	// PURL is a path.Match glob over the package URL ("*" stops at "/").
	PURL string `json:"purl,omitempty"`
	// Finding matches a vulnerability on the component.
	Finding *Finding `json:"finding,omitempty"`
	// DependencyScope lists depgraph scopes (root, direct, transitive, unknown).
	DependencyScope []string `json:"dependency_scope,omitempty"`
	// LicenseSource lists reasons a license stayed unresolved (license.UnresolvedReasons).
	LicenseSource []string `json:"license_source,omitempty"`
}

// Finding matches findings at or above MinSeverity, older than OlderThanDays,
// whose VEX status is in VEXStatusIn ("none" = no statement; empty = any).
type Finding struct {
	MinSeverity   string   `json:"min_severity"`
	OlderThanDays int      `json:"older_than_days,omitempty"`
	VEXStatusIn   []string `json:"vex_status_in,omitempty"`
}

// MaxDays bounds older_than_days the same way remediation bounds SLA windows.
const MaxDays = 3650

// pendingSubjects are subjects #517 names whose data BOMHort does not store
// yet. A rule over them could never match, which would read as a clean fleet,
// so they are rejected until the data lands.
var pendingSubjects = map[string]string{
	"version_distance": "#509",
	"eol":              "#510",
	"integrity":        "#516",
}

// UnmarshalJSON enforces one subject per condition and names pending ones.
func (c *Condition) UnmarshalJSON(data []byte) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return err
	}
	for k := range keys {
		if issue, ok := pendingSubjects[k]; ok {
			return fmt.Errorf("condition %q is not supported yet: BOMHort does not store that data (%s)", k, issue)
		}
	}
	if len(keys) != 1 {
		return fmt.Errorf("a condition must have exactly one subject, got %d", len(keys))
	}
	type plain Condition
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode((*plain)(c))
}

// Load reads and validates a component-policy.json file.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read component policy %s: %w", path, err)
	}
	return Parse(data, path)
}

// Parse decodes and validates a component policy. name only labels errors.
func Parse(data []byte, name string) (*File, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse component policy %s: %w", name, err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("component policy %s must contain exactly one JSON object", name)
	}
	if f.Rules == nil {
		return nil, fmt.Errorf("component policy %s must contain a rules array (use [] for none)", name)
	}
	seen := map[string]bool{}
	for i := range f.Rules {
		r := &f.Rules[i]
		r.Name = strings.TrimSpace(r.Name)
		r.Severity = strings.ToLower(strings.TrimSpace(r.Severity))
		if r.Name == "" || seen[r.Name] {
			return nil, fmt.Errorf("component policy %s: rule %d has an empty or duplicate name %q", name, i, r.Name)
		}
		seen[r.Name] = true
		if err := r.validate(); err != nil {
			return nil, fmt.Errorf("component policy %s: rule %q: %w", name, r.Name, err)
		}
	}
	return &f, nil
}

func (r *Rule) validate() error {
	if !slices.Contains([]string{"fail", "warn", "info"}, r.Severity) {
		return fmt.Errorf("severity must be fail, warn or info, got %q", r.Severity)
	}
	// Conditions are ANDed, so none would match every component.
	if len(r.Conditions) == 0 {
		return fmt.Errorf("needs at least one condition")
	}
	for i := range r.Conditions {
		if err := r.Conditions[i].validate(); err != nil {
			return fmt.Errorf("condition %d: %w", i, err)
		}
	}
	return nil
}

func (c *Condition) validate() error {
	switch {
	case c.PURL != "":
		if !strings.HasPrefix(c.PURL, "pkg:") {
			return fmt.Errorf("purl %q must start with pkg:", c.PURL)
		}
		if _, err := path.Match(c.PURL, ""); err != nil {
			return fmt.Errorf("purl %q: %w", c.PURL, err)
		}
	case c.Finding != nil:
		f := c.Finding
		f.MinSeverity = strings.ToUpper(strings.TrimSpace(f.MinSeverity))
		if !slices.Contains([]string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}, f.MinSeverity) {
			return fmt.Errorf("finding.min_severity must be CRITICAL, HIGH, MEDIUM or LOW, got %q", f.MinSeverity)
		}
		if f.OlderThanDays < 0 || f.OlderThanDays > MaxDays {
			return fmt.Errorf("finding.older_than_days must be between 0 and %d, got %d", MaxDays, f.OlderThanDays)
		}
		return oneOf("finding.vex_status_in", f.VEXStatusIn, []string{"none", "affected", "under_investigation", "not_affected", "fixed"})
	case len(c.DependencyScope) > 0:
		return oneOf("dependency_scope", c.DependencyScope, []string{depgraph.ScopeRoot, depgraph.ScopeDirect, depgraph.ScopeTransitive, depgraph.ScopeUnknown})
	case len(c.LicenseSource) > 0:
		return oneOf("license_source", c.LicenseSource, license.UnresolvedReasons)
	default:
		return fmt.Errorf("condition has an empty subject")
	}
	return nil
}

func oneOf(field string, values, allowed []string) error {
	for _, v := range values {
		if !slices.Contains(allowed, v) {
			return fmt.Errorf("%s: unknown value %q (allowed: %s)", field, v, strings.Join(allowed, ", "))
		}
	}
	return nil
}

// Watcher keeps the component policy current (see rulesource).
type Watcher = rulesource.Watcher[*File]

// Watch returns a watcher for the policy described by opts. A missing file
// means no rules. Nothing is fetched until the first Refresh.
func Watch(opts rulesource.Options) (*Watcher, error) {
	f, err := rulesource.New(opts)
	if err != nil {
		return nil, err
	}
	return rulesource.NewWatcher(f, func(data []byte) (*File, error) {
		return Parse(data, f.Describe())
	}), nil
}

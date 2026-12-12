package license

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
)

// DefaultInternalLicense is assigned to packages matched by an internal
// component rule that omits "license" (#514).
const DefaultInternalLicense = "LicenseRef-Internal"

// InternalComponentRule classifies first-party / internal packages matched by
// PURLPattern (a glob on the versionless PURL).
type InternalComponentRule struct {
	PURLPattern         string `json:"purl_pattern"`
	License             string `json:"license,omitempty"`
	VulnerabilityLookup *bool  `json:"vulnerability_lookup,omitempty"`
}

// EffectiveLicense returns the rule's configured license or DefaultInternalLicense.
func (r InternalComponentRule) EffectiveLicense() string {
	if s := strings.TrimSpace(r.License); s != "" {
		return s
	}
	return DefaultInternalLicense
}

// LookupVulnerabilities reports whether OSV/advisory lookups should run for
// packages matching this rule. Defaults to false.
func (r InternalComponentRule) LookupVulnerabilities() bool {
	return r.VulnerabilityLookup != nil && *r.VulnerabilityLookup
}

// InternalComponentsFile is the on-disk / API representation of
// internal-components.json (#514).
type InternalComponentsFile struct {
	Description string                  `json:"description,omitempty"`
	Rules       []InternalComponentRule `json:"rules"`
}

// InternalComponentIndex is the compiled, immutable set of internal component
// rules evaluated at ingest and during retroactive rechecks.
type InternalComponentIndex struct {
	description string
	rules       []compiledInternalRule
}

type compiledInternalRule struct {
	rule    InternalComponentRule
	pattern string // normalized versionless glob pattern
}

// InternalComponentsWatcher keeps internal-components.json current via rulesource.
type InternalComponentsWatcher = rulesource.Watcher[*InternalComponentIndex]

// WatchInternalComponents returns a watcher for the internal-components document
// described by opts. Nothing is fetched until the first Refresh.
func WatchInternalComponents(opts rulesource.Options) (*InternalComponentsWatcher, error) {
	f, err := rulesource.New(opts)
	if err != nil {
		return nil, err
	}
	return rulesource.NewWatcher(f, func(data []byte) (*InternalComponentIndex, error) {
		return ParseInternalComponents(data, f.Describe())
	}), nil
}

// ParseInternalComponents decodes and validates an internal-components.json
// document. Unknown fields are rejected so typos in rule keys fail visibly.
func ParseInternalComponents(data []byte, source string) (*InternalComponentIndex, error) {
	var file InternalComponentsFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("parse internal components %s: %w", source, err)
	}

	idx := &InternalComponentIndex{
		description: strings.TrimSpace(file.Description),
		rules:       make([]compiledInternalRule, 0, len(file.Rules)),
	}
	for i, raw := range file.Rules {
		pat := strings.TrimSpace(raw.PURLPattern)
		if pat == "" {
			return nil, fmt.Errorf("internal components %s: rules[%d].purl_pattern must not be empty", source, i)
		}
		if !strings.HasPrefix(strings.ToLower(pat), "pkg:") {
			return nil, fmt.Errorf("internal components %s: rules[%d].purl_pattern %q must start with pkg:", source, i, pat)
		}
		lic := raw.EffectiveLicense()
		vulnLookup := raw.LookupVulnerabilities()
		normalizedRule := InternalComponentRule{
			PURLPattern:         pat,
			License:             lic,
			VulnerabilityLookup: &vulnLookup,
		}
		idx.rules = append(idx.rules, compiledInternalRule{
			rule:    normalizedRule,
			pattern: normalizePURLForMatch(pat),
		})
	}
	return idx, nil
}

// Len returns the number of configured internal component rules.
func (idx *InternalComponentIndex) Len() int {
	if idx == nil {
		return 0
	}
	return len(idx.rules)
}

// File returns the normalized document suitable for JSON serialization by the
// read-only GET /api/v1/internal-components endpoint.
func (idx *InternalComponentIndex) File() InternalComponentsFile {
	if idx == nil {
		return InternalComponentsFile{Rules: []InternalComponentRule{}}
	}
	out := make([]InternalComponentRule, len(idx.rules))
	for i, r := range idx.rules {
		out[i] = r.rule
	}
	return InternalComponentsFile{
		Description: idx.description,
		Rules:       out,
	}
}

// Match returns the first rule whose purl_pattern matches purl (with @version,
// ?qualifiers, and #subpath stripped), or false if no rule matches.
func (idx *InternalComponentIndex) Match(purl string) (InternalComponentRule, bool) {
	if idx == nil || len(idx.rules) == 0 || strings.TrimSpace(purl) == "" {
		return InternalComponentRule{}, false
	}
	target := normalizePURLForMatch(stripPURLVersion(purl))
	if target == "" {
		return InternalComponentRule{}, false
	}
	for _, r := range idx.rules {
		if matchGlob(r.pattern, target) {
			return r.rule, true
		}
	}
	return InternalComponentRule{}, false
}

// stripPURLVersion removes #subpath, ?qualifiers, and @version from a PURL so
// rules match across all versions of a package. Scoped npm PURLs like
// pkg:npm/@acme/pkg@1.0.0 keep the scope's "@" intact.
func stripPURLVersion(purl string) string {
	s := strings.TrimSpace(purl)
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '?'); i >= 0 {
		s = s[:i]
	}
	// Version delimiter is the last "@" after the last "/" (so scoped npm
	// "@acme/pkg" keeps its namespace intact).
	lastSlash := strings.LastIndexByte(s, '/')
	if lastSlash >= 0 {
		if at := strings.LastIndexByte(s[lastSlash+1:], '@'); at >= 0 {
			s = s[:lastSlash+1+at]
		}
	} else if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[:at]
	}
	return s
}

// normalizePURLForMatch unescapes percent-encoded scope tokens (e.g. %40 -> @)
// and lowercases the pkg:<type>/ prefix for consistent glob matching.
func normalizePURLForMatch(s string) string {
	s = strings.TrimSpace(s)
	if unesc, err := url.PathUnescape(s); err == nil {
		s = unesc
	}
	if slash := strings.IndexByte(s, '/'); slash > 0 {
		s = strings.ToLower(s[:slash]) + s[slash:]
	}
	return s
}

// matchGlob matches s against pattern where '*' matches zero or more of any
// rune (including '/') and '?' matches any single rune.
func matchGlob(pattern, s string) bool {
	p := []rune(pattern)
	t := []rune(s)
	pi, ti := 0, 0
	starIdx, matchIdx := -1, 0

	for ti < len(t) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case pi < len(p) && p[pi] == '*':
			starIdx = pi
			matchIdx = ti
			pi++
		case starIdx != -1:
			pi = starIdx + 1
			matchIdx++
			ti = matchIdx
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

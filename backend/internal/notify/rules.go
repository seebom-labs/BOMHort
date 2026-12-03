// Package notify evaluates config-driven notification rules against BOMHort
// events (new findings, KEV findings, ingested SBOMs, policy violations) and
// delivers minimal payloads to Slack, Microsoft Teams, or HMAC-signed generic
// webhooks (#651).
package notify

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/origin"
	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
)

// EventType identifies a BOMHort event that notification rules can match.
type EventType string

const (
	EventFindingNew      EventType = "finding.new"
	EventFindingKEV      EventType = "finding.kev"
	EventSBOMIngested    EventType = "sbom.ingested"
	EventPolicyViolation EventType = "policy.violation"
)

// TargetType identifies the webhook payload format.
type TargetType string

const (
	TargetSlack   TargetType = "slack"
	TargetTeams   TargetType = "teams"
	TargetWebhook TargetType = "webhook"
)

// StringList accepts either a single JSON string or a JSON array of strings.
type StringList []string

// UnmarshalJSON parses either "value" or ["a", "b"].
func (s *StringList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*s = nil
		return nil
	}
	if trimmed[0] == '"' {
		var single string
		if err := json.Unmarshal(data, &single); err != nil {
			return err
		}
		*s = []string{single}
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	*s = list
	return nil
}

// Config is the top-level JSON schema of notification-rules.json.
type Config struct {
	DryRun bool   `json:"dry_run,omitempty"`
	Rules  []Rule `json:"rules"`
}

// Rule describes one event/filter/target routing entry.
type Rule struct {
	Name    string      `json:"name"`
	Enabled *bool       `json:"enabled,omitempty"`
	DryRun  bool        `json:"dry_run,omitempty"`
	Event   EventType   `json:"event,omitempty"`
	Events  []EventType `json:"events,omitempty"`
	Filter  Filter      `json:"filter,omitempty"`
	Target  *Target     `json:"target,omitempty"`
	Targets []Target    `json:"targets,omitempty"`
}

// Filter narrows which events match a rule. Empty fields match everything;
// multiple values within one field are ORed, and fields are ANDed together.
type Filter struct {
	Severity StringList `json:"severity,omitempty"`
	KEV      *bool      `json:"kev,omitempty"`
	Project  StringList `json:"project,omitempty"`
	Projects StringList `json:"projects,omitempty"`
	Cluster  StringList `json:"cluster,omitempty"`
	Clusters StringList `json:"clusters,omitempty"`
	Origin   StringList `json:"origin,omitempty"`
	Origins  StringList `json:"origins,omitempty"`
}

// Target configures one outbound delivery destination.
type Target struct {
	Name      string     `json:"name,omitempty"`
	Type      TargetType `json:"type"`
	URLEnv    string     `json:"url_env,omitempty"`
	URL       string     `json:"url,omitempty"`
	SecretEnv string     `json:"secret_env,omitempty"`
	// Secret is rejected at parse time so credentials are never stored in plaintext ConfigMaps.
	Secret string `json:"secret,omitempty"`
}

// ParseOptions controls how notification-rules.json is validated and resolved.
type ParseOptions struct {
	// LookupEnv resolves url_env and secret_env. Defaults to os.LookupEnv.
	LookupEnv func(string) (string, bool)
	// AllowInsecureHTTP permits http:// target URLs (e.g. local/in-cluster dev).
	// By default only https:// URLs are accepted.
	AllowInsecureHTTP bool
	// ForceDryRun treats every rule as dry-run (e.g. NOTIFICATION_DRY_RUN=true),
	// allowing rules whose url_env secret is not yet provisioned to be evaluated.
	ForceDryRun bool
}

// RuleSet is a validated, compiled set of notification rules ready for matching.
type RuleSet struct {
	DryRun bool
	Rules  []compiledRule
}

type compiledRule struct {
	Name    string
	DryRun  bool
	Events  map[EventType]bool
	Filter  compiledFilter
	Targets []resolvedTarget
}

type compiledFilter struct {
	Severities map[string]bool
	KEV        *bool
	Projects   []string
	Clusters   []string
	Origins    map[string]bool
}

type resolvedTarget struct {
	Name     string
	Type     TargetType
	URL      string
	Secret   string
	Identity string // stable dedup key that never leaks raw credentials in logs
}

var envVarNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Parse validates raw notification-rules.json bytes and resolves secret env refs.
func Parse(raw []byte, opts ParseOptions) (*RuleSet, error) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return &RuleSet{}, nil
	}
	lookup := opts.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}

	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse notification rules JSON: %w", err)
	}

	rs := &RuleSet{DryRun: cfg.DryRun || opts.ForceDryRun}
	seenNames := make(map[string]bool, len(cfg.Rules))

	for i, r := range cfg.Rules {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			return nil, fmt.Errorf("rule[%d]: name is required", i)
		}
		if seenNames[name] {
			return nil, fmt.Errorf("rule %q: duplicate rule name", name)
		}
		seenNames[name] = true

		if r.Enabled != nil && !*r.Enabled {
			continue
		}

		// Collect and validate events.
		rawEvents := append([]EventType{}, r.Events...)
		if r.Event != "" {
			rawEvents = append(rawEvents, r.Event)
		}
		if len(rawEvents) == 0 {
			return nil, fmt.Errorf("rule %q: at least one event is required", name)
		}
		events := make(map[EventType]bool, len(rawEvents))
		for _, ev := range rawEvents {
			ev = EventType(strings.ToLower(strings.TrimSpace(string(ev))))
			if !isValidEventType(ev) {
				return nil, fmt.Errorf("rule %q: unsupported event %q", name, ev)
			}
			events[ev] = true
		}

		// Compile and validate filter.
		cf, err := compileFilter(name, r.Filter)
		if err != nil {
			return nil, err
		}

		// Collect and resolve targets.
		rawTargets := append([]Target{}, r.Targets...)
		if r.Target != nil {
			rawTargets = append(rawTargets, *r.Target)
		}
		if len(rawTargets) == 0 {
			return nil, fmt.Errorf("rule %q: at least one target is required", name)
		}

		ruleDryRun := rs.DryRun || r.DryRun
		targets := make([]resolvedTarget, 0, len(rawTargets))
		for j, t := range rawTargets {
			rt, err := resolveTarget(name, j, t, ruleDryRun, opts.AllowInsecureHTTP, lookup)
			if err != nil {
				return nil, err
			}
			targets = append(targets, rt)
		}

		rs.Rules = append(rs.Rules, compiledRule{
			Name:    name,
			DryRun:  ruleDryRun,
			Events:  events,
			Filter:  cf,
			Targets: targets,
		})
	}

	return rs, nil
}

// Watch returns a rulesource.Watcher that keeps notification rules current as
// the mounted ConfigMap or remote document changes. Missing local files yield
// an empty RuleSet (notifications disabled).
func Watch(srcOpts rulesource.Options, parseOpts ParseOptions) (*rulesource.Watcher[*RuleSet], error) {
	src, err := rulesource.New(srcOpts)
	if err != nil {
		return nil, err
	}
	return rulesource.NewWatcher(src, func(raw []byte) (*RuleSet, error) {
		return Parse(raw, parseOpts)
	}), nil
}

func isValidEventType(ev EventType) bool {
	switch ev {
	case EventFindingNew, EventFindingKEV, EventSBOMIngested, EventPolicyViolation:
		return true
	default:
		return false
	}
}

func compileFilter(ruleName string, f Filter) (compiledFilter, error) {
	var cf compiledFilter
	if len(f.Severity) > 0 {
		cf.Severities = make(map[string]bool, len(f.Severity))
		for _, s := range f.Severity {
			u := strings.ToUpper(strings.TrimSpace(s))
			switch u {
			case "CRITICAL", "HIGH", "MEDIUM", "LOW":
				cf.Severities[u] = true
			default:
				return cf, fmt.Errorf("rule %q: invalid severity %q (expected CRITICAL, HIGH, MEDIUM, or LOW)", ruleName, s)
			}
		}
	}
	cf.KEV = f.KEV

	for _, p := range append(append([]string{}, f.Project...), f.Projects...) {
		if p = strings.TrimSpace(p); p != "" {
			cf.Projects = append(cf.Projects, p)
		}
	}
	for _, c := range append(append([]string{}, f.Cluster...), f.Clusters...) {
		if c = strings.TrimSpace(c); c != "" {
			cf.Clusters = append(cf.Clusters, c)
		}
	}

	rawOrigins := append(append([]string{}, f.Origin...), f.Origins...)
	if len(rawOrigins) > 0 {
		cf.Origins = make(map[string]bool, len(rawOrigins))
		for _, o := range rawOrigins {
			norm := origin.Normalize(o)
			if norm == "" || !origin.IsValid(norm) {
				return cf, fmt.Errorf("rule %q: invalid origin %q", ruleName, o)
			}
			cf.Origins[norm] = true
		}
	}
	return cf, nil
}

func resolveTarget(
	ruleName string,
	idx int,
	t Target,
	dryRun bool,
	allowInsecureHTTP bool,
	lookup func(string) (string, bool),
) (resolvedTarget, error) {
	tType := TargetType(strings.ToLower(strings.TrimSpace(string(t.Type))))
	switch tType {
	case TargetSlack, TargetTeams, TargetWebhook:
	default:
		return resolvedTarget{}, fmt.Errorf("rule %q target[%d]: unsupported type %q (expected slack, teams, or webhook)", ruleName, idx, t.Type)
	}

	tName := strings.TrimSpace(t.Name)
	if tName == "" {
		tName = fmt.Sprintf("%s-%d", tType, idx+1)
	}

	if strings.TrimSpace(t.Secret) != "" {
		return resolvedTarget{}, fmt.Errorf("rule %q target %q: inline secret is not allowed; store secrets in a Kubernetes Secret and reference via secret_env", ruleName, tName)
	}

	urlEnv := strings.TrimSpace(t.URLEnv)
	directURL := strings.TrimSpace(t.URL)
	if urlEnv != "" && directURL != "" {
		return resolvedTarget{}, fmt.Errorf("rule %q target %q: url and url_env are mutually exclusive", ruleName, tName)
	}
	if urlEnv == "" && directURL == "" {
		return resolvedTarget{}, fmt.Errorf("rule %q target %q: url_env or url is required", ruleName, tName)
	}

	var targetURL string
	var identity string
	if urlEnv != "" {
		if !envVarNameRe.MatchString(urlEnv) {
			return resolvedTarget{}, fmt.Errorf("rule %q target %q: invalid url_env name %q", ruleName, tName, urlEnv)
		}
		v, ok := lookup(urlEnv)
		v = strings.TrimSpace(v)
		if !ok || v == "" {
			if !dryRun {
				return resolvedTarget{}, fmt.Errorf("rule %q target %q: environment variable %s is not set", ruleName, tName, urlEnv)
			}
			identity = fmt.Sprintf("%s|env:%s", tType, urlEnv)
		} else {
			targetURL = v
		}
	} else {
		targetURL = directURL
	}

	if targetURL != "" {
		if err := validateTargetURL(targetURL, allowInsecureHTTP); err != nil {
			return resolvedTarget{}, fmt.Errorf("rule %q target %q: %w", ruleName, tName, err)
		}
		identity = fmt.Sprintf("%s|%s", tType, targetURL)
	}

	var secret string
	if secretEnv := strings.TrimSpace(t.SecretEnv); secretEnv != "" {
		if tType != TargetWebhook {
			return resolvedTarget{}, fmt.Errorf("rule %q target %q: secret_env is only supported for webhook targets", ruleName, tName)
		}
		if !envVarNameRe.MatchString(secretEnv) {
			return resolvedTarget{}, fmt.Errorf("rule %q target %q: invalid secret_env name %q", ruleName, tName, secretEnv)
		}
		v, ok := lookup(secretEnv)
		if (!ok || v == "") && !dryRun {
			return resolvedTarget{}, fmt.Errorf("rule %q target %q: secret environment variable %s is not set", ruleName, tName, secretEnv)
		}
		secret = v
	}

	return resolvedTarget{
		Name:     tName,
		Type:     tType,
		URL:      targetURL,
		Secret:   secret,
		Identity: identity,
	}, nil
}

func validateTargetURL(raw string, allowInsecureHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid target URL")
	}
	if u.User != nil {
		return fmt.Errorf("target URL must not contain embedded user credentials")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if allowInsecureHTTP {
			return nil
		}
		return fmt.Errorf("target URL must use https:// (set NOTIFICATION_ALLOW_INSECURE_HTTP=true for internal HTTP receivers)")
	default:
		return fmt.Errorf("unsupported URL scheme %q (expected https)", u.Scheme)
	}
}

func (f compiledFilter) matches(ev Event) bool {
	if len(f.Severities) > 0 {
		if ev.Finding == nil || !f.Severities[strings.ToUpper(ev.Finding.Severity)] {
			return false
		}
	}
	if f.KEV != nil {
		if ev.Finding == nil || ev.Finding.KEV != *f.KEV {
			return false
		}
	}
	if len(f.Projects) > 0 && !matchesAnyPattern(f.Projects, ev.Project) {
		return false
	}
	if len(f.Clusters) > 0 && !matchesAnyPattern(f.Clusters, ev.Cluster) {
		return false
	}
	if len(f.Origins) > 0 {
		if !f.Origins[origin.Normalize(ev.Origin)] {
			return false
		}
	}
	return true
}

// matchesAnyPattern checks exact matches or trailing-* prefix patterns.
func matchesAnyPattern(patterns []string, value string) bool {
	if value == "" {
		return false
	}
	for _, p := range patterns {
		if p == "*" {
			return true
		}
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(value, strings.TrimSuffix(p, "*")) {
				return true
			}
		} else if value == p {
			return true
		}
	}
	return false
}

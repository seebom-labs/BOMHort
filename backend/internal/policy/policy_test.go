package policy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
)

const example = `{
  "description": "example",
  "rules": [
    {"name": "no-left-pad", "severity": "FAIL", "conditions": [{"purl": "pkg:npm/left-pad@*"}]},
    {"name": "stale-critical", "severity": "warn", "scope": {"cluster": "prod", "tag": "team:payments"},
     "conditions": [
       {"finding": {"min_severity": "critical", "older_than_days": 30, "vex_status_in": ["none", "under_investigation"]}},
       {"dependency_scope": ["direct", "root"]}
     ]},
    {"name": "unresolved-license", "severity": "info", "conditions": [{"license_source": ["unresolved", "not-published"]}]}
  ]
}`

func TestParse_Example(t *testing.T) {
	f, err := Parse([]byte(example), "example")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Rules) != 3 {
		t.Fatalf("got %d rules, want 3", len(f.Rules))
	}
	if r := f.Rules[0]; r.Severity != "fail" || r.Conditions[0].PURL != "pkg:npm/left-pad@*" {
		t.Errorf("rule 0 = %+v", r)
	}
	r := f.Rules[1]
	if r.Scope.Cluster != "prod" || r.Scope.Tag != "team:payments" || len(r.Conditions) != 2 {
		t.Errorf("rule 1 = %+v", r)
	}
	if fc := r.Conditions[0].Finding; fc == nil || fc.MinSeverity != "CRITICAL" || fc.OlderThanDays != 30 || len(fc.VEXStatusIn) != 2 {
		t.Errorf("rule 1 finding = %+v", fc)
	}
	if got := f.Rules[2].Conditions[0].LicenseSource; len(got) != 2 {
		t.Errorf("rule 2 license_source = %v", got)
	}
}

func TestParse_EmptyRules(t *testing.T) {
	f, err := Parse([]byte(`{"rules":[]}`), "x")
	if err != nil || len(f.Rules) != 0 {
		t.Fatalf("Parse = %+v, %v", f, err)
	}
}

func TestParse_Rejects(t *testing.T) {
	rule := func(cond string) string {
		return `{"rules":[{"name":"r","severity":"fail","conditions":[` + cond + `]}]}`
	}
	tests := []struct{ name, raw, want string }{
		{"invalid json", `{`, "parse"},
		{"trailing data", `{"rules":[]} {}`, "exactly one JSON object"},
		{"no rules array", `{}`, "rules array"},
		{"unknown top-level key", `{"rules":[],"rule":[]}`, "unknown field"},
		{"empty name", `{"rules":[{"name":" ","severity":"fail","conditions":[{"purl":"pkg:npm/a"}]}]}`, "empty or duplicate"},
		{"duplicate name", `{"rules":[{"name":"a","severity":"fail","conditions":[{"purl":"pkg:npm/a"}]},{"name":"a","severity":"warn","conditions":[{"purl":"pkg:npm/b"}]}]}`, "empty or duplicate"},
		{"bad severity", `{"rules":[{"name":"r","severity":"block","conditions":[{"purl":"pkg:npm/a"}]}]}`, "severity"},
		{"no conditions", `{"rules":[{"name":"r","severity":"fail","conditions":[]}]}`, "at least one condition"},
		{"unknown scope key", `{"rules":[{"name":"r","severity":"fail","scope":{"team":"x"},"conditions":[{"purl":"pkg:npm/a"}]}]}`, "unknown field"},
		{"two subjects", rule(`{"purl":"pkg:npm/a","dependency_scope":["direct"]}`), "exactly one subject"},
		{"unknown subject", rule(`{"cel":"true"}`), "unknown field"},
		{"empty subject", rule(`{"purl":""}`), "empty subject"},
		{"purl without pkg:", rule(`{"purl":"npm/left-pad"}`), "pkg:"},
		{"bad glob", rule(`{"purl":"pkg:npm/[a"}`), "syntax error"},
		{"bad min_severity", rule(`{"finding":{"min_severity":"SEVERE"}}`), "min_severity"},
		{"negative age", rule(`{"finding":{"min_severity":"HIGH","older_than_days":-1}}`), "older_than_days"},
		{"age over max", rule(`{"finding":{"min_severity":"HIGH","older_than_days":3651}}`), "older_than_days"},
		{"unknown finding key", rule(`{"finding":{"min_severity":"HIGH","age_days":3}}`), "unknown field"},
		{"bad vex status", rule(`{"finding":{"min_severity":"HIGH","vex_status_in":["suppressed"]}}`), "vex_status_in"},
		{"bad dependency scope", rule(`{"dependency_scope":["indirect"]}`), "dependency_scope"},
		{"bad license source", rule(`{"license_source":["github"]}`), "license_source"},
		{"version distance pending", rule(`{"version_distance":"major"}`), "#509"},
		{"eol pending", rule(`{"eol":{"past":true}}`), "#510"},
		{"integrity pending", rule(`{"integrity":"mismatch"}`), "#516"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.raw), "x")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Parse(%s) error = %v, want it to contain %q", tt.raw, err, tt.want)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "component-policy.json")
	if _, err := Load(path); err == nil {
		t.Fatal("Load of a missing file succeeded")
	}
	if err := os.WriteFile(path, []byte(example), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err := Load(path); err != nil || len(f.Rules) != 3 {
		t.Fatalf("Load = %+v, %v", f, err)
	}
}

// A missing file is no rules; a broken edit is ErrInvalid and keeps the last
// good policy.
func TestWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "component-policy.json")
	w, err := Watch(rulesource.Options{Paths: []string{path}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := w.Refresh(ctx); err != nil {
		t.Fatalf("missing file: %v", err)
	}
	if snap := w.Current(); !snap.Ready || snap.Present || snap.Value != nil {
		t.Fatalf("missing file must be ready, absent and nil: %+v", snap)
	}
	if err := os.WriteFile(path, []byte(example), 0o600); err != nil {
		t.Fatal(err)
	}
	if changed, err := w.Refresh(ctx); err != nil || !changed {
		t.Fatalf("valid file: changed=%v err=%v", changed, err)
	}
	if err := os.WriteFile(path, []byte(`{"rules":[{"name":"r","severity":"fail","conditions":[{"eol":{"past":true}}]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Refresh(ctx); !errors.Is(err, rulesource.ErrInvalid) {
		t.Fatalf("pending subject: err = %v, want ErrInvalid", err)
	}
	if snap := w.Current(); snap.Value == nil || len(snap.Value.Rules) != 3 {
		t.Fatalf("last good policy must stay current: %+v", snap)
	}
}

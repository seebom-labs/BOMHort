package main

import "testing"

func TestParseScope(t *testing.T) {
	cases := []struct {
		raw   string
		scope string
		ok    bool
	}{
		{"", "", true},
		{"direct", "direct", true},
		{"transitive", "transitive", true},
		{"root", "root", true},
		{"unknown", "unknown", true},
		{"DIRECT", "", false},
		{"indirect", "", false},
		{"1", "", false},
	}
	for _, c := range cases {
		scope, ok := parseScope(c.raw)
		if scope != c.scope || ok != c.ok {
			t.Errorf("parseScope(%q) = (%q, %v), want (%q, %v)", c.raw, scope, ok, c.scope, c.ok)
		}
	}
}

func TestParseEvaluation(t *testing.T) {
	cases := []struct {
		raw              string
		notEvaluatedOnly bool
		ok               bool
	}{
		{"", false, true},
		{"not_evaluated", true, true},
		{"NOT_EVALUATED", false, false},
		{"evaluated", false, false},
		{"not_evaluated ", false, false},
	}
	for _, c := range cases {
		only, ok := parseEvaluation(c.raw)
		if only != c.notEvaluatedOnly || ok != c.ok {
			t.Errorf("parseEvaluation(%q) = (%v, %v), want (%v, %v)", c.raw, only, ok, c.notEvaluatedOnly, c.ok)
		}
	}
}

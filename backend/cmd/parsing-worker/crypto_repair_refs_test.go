package main

import (
	"strings"
	"testing"
)

func TestValidateRepairReferences(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{"valid", `{"metadata":{"component":{"bom-ref":"root"}},"components":[{"bom-ref":"lib"}],"dependencies":[{"ref":"root","dependsOn":["lib"]}]}`, ""},
		{"metadata duplicate", `{"metadata":{"component":{"bom-ref":"asset"}},"components":[{"bom-ref":"asset"}]}`, "duplicate"},
		{"nested duplicate", `{"components":[{"bom-ref":"a","components":[{"bom-ref":"a"}]}]}`, "duplicate"},
		{"unknown source is ignored", `{"components":[{"bom-ref":"a"}],"dependencies":[{"ref":"missing","dependsOn":["a"]}]}`, ""},
		{"unknown target is ignored", `{"components":[{"bom-ref":"a"}],"dependencies":[{"ref":"a","dependsOn":["missing"]}]}`, ""},
		{"unknown provided component is ignored", `{"components":[{"bom-ref":"a"}],"dependencies":[{"ref":"a","provides":["missing"]}]}`, ""},
		{"invalid ref", `{"components":[{"bom-ref":42}]}`, "non-string"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRepairReferences([]byte(tt.doc))
			if (tt.want == "" && err != nil) || (tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want))) {
				t.Fatalf("got %v, want %q", err, tt.want)
			}
		})
	}
}

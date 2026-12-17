package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun_OfflineTableAndJSON(t *testing.T) {
	t.Parallel()

	sbomPath := filepath.Join("..", "..", "..", "sboms", "_example-intoto.spdx.json")

	var tableOut bytes.Buffer
	if err := run([]string{"-sbom", sbomPath, "-offline=true"}, &tableOut); err != nil {
		t.Fatalf("table run failed: %v", err)
	}
	if !strings.Contains(tableOut.String(), "SOURCE") || !strings.Contains(tableOut.String(), "deps.dev") {
		t.Fatalf("unexpected table output:\n%s", tableOut.String())
	}

	var jsonOut bytes.Buffer
	if err := run([]string{"-sbom", sbomPath, "-offline=true", "-json=true"}, &jsonOut); err != nil {
		t.Fatalf("json run failed: %v", err)
	}
	var decoded struct {
		PackageCount int   `json:"package_count"`
		Summaries    []any `json:"summaries"`
	}
	if err := json.Unmarshal(jsonOut.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, jsonOut.String())
	}
	if decoded.PackageCount == 0 || len(decoded.Summaries) == 0 {
		t.Fatalf("expected non-empty summary, got %+v", decoded)
	}
}

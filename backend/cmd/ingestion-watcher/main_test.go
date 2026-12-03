package main

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/config"
)

func TestIngestLocalFiles_SanitizesScanErrorLog(t *testing.T) {
	dir := t.TempDir()
	// A dangling symlink named like an SBOM with an injected newline causes
	// scanner.Scan() to fail hashing and return an error embedding the path.
	badLink := filepath.Join(dir, "bad\nERROR: forged.spdx.json")
	if err := os.Symlink(filepath.Join(dir, "does-not-exist"), badLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	cfg := &config.Config{SBOMDir: dir}
	enqueued, seen := ingestLocalFiles(context.Background(), cfg, nil, nil, new(int))
	if enqueued != 0 || seen != 0 {
		t.Fatalf("got (%d, %d), want (0, 0)", enqueued, seen)
	}

	logged := buf.String()
	if !strings.Contains(logged, "WARNING: Failed to scan local SBOM directory") {
		t.Fatalf("expected scan warning in log, got %q", logged)
	}
	if strings.Contains(logged, "\nERROR: forged.spdx.json") {
		t.Errorf("log injection detected in output: %q", logged)
	}
}

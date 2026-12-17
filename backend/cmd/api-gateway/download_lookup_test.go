package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
)

type fakeSourceFileQuerier struct {
	sourceFile string
	err        error
}

func (f fakeSourceFileQuerier) QuerySBOMSourceFile(context.Context, string) (string, error) {
	return f.sourceFile, f.err
}

// A failed lookup must not be answered as "SBOM not found" (#758): only an
// unknown SBOM is a 404, and only a real failure is logged as an error.
func TestDownloadSourceFile(t *testing.T) {
	const sbomID = "550e8400-e29b-41d4-a716-446655440000"
	tests := []struct {
		name      string
		q         fakeSourceFileQuerier
		wantOK    bool
		wantCode  int
		wantBody  string
		wantError bool // an ERROR line in the log
	}{
		{"found", fakeSourceFileQuerier{sourceFile: "s3://bucket/app.spdx.json"}, true, http.StatusOK, "", false},
		{"unknown sbom", fakeSourceFileQuerier{err: clickhouse.ErrSBOMNotFound}, false, http.StatusNotFound, "SBOM not found", false},
		{"no source file", fakeSourceFileQuerier{}, false, http.StatusNotFound, "SBOM not found", false},
		{"lookup failed", fakeSourceFileQuerier{err: errors.New("dial tcp: connection refused")}, false, http.StatusInternalServerError, "Failed to look up SBOM", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			prev := log.Writer()
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(prev) })

			req := httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/download", nil)
			rec := httptest.NewRecorder()
			got, ok := downloadSourceFile(rec, req, tc.q, sbomID)

			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && got != tc.q.sourceFile {
				t.Errorf("source file = %q, want %q", got, tc.q.sourceFile)
			}
			if rec.Code != tc.wantCode {
				t.Errorf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			if ok && rec.Body.Len() != 0 {
				t.Errorf("wrote %q on success, want nothing", rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Errorf("body = %q, want it to contain %q", rec.Body.String(), tc.wantBody)
			}
			if gotError := strings.Contains(logs.String(), "ERROR"); gotError != tc.wantError {
				t.Errorf("ERROR logged = %v, want %v (log: %q)", gotError, tc.wantError, logs.String())
			}
		})
	}
}

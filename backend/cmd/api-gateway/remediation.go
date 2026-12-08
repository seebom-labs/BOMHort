package main

import (
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/remediation"
)

const invalidStatusMsg = "Invalid status (expected open, in_progress, mitigated, fixed, not_affected, or overdue)"

func parseRemediationStatus(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", true
	}
	if !remediation.ValidStatus(s) {
		return "", false
	}
	return s, true
}

// initRemediationPolicy loads remediation-policy.json from path.
// If path is empty or the file does not exist, DefaultPolicy() is activated and
// loadedFromFile is false. If the file exists but fails to read, parse, or
// validate, an error is returned so the gateway refuses to start with a broken
// policy.
func initRemediationPolicy(path string) (remediation.Policy, bool, error) {
	if path == "" {
		p := remediation.DefaultPolicy()
		remediation.SetPolicy(p)
		return p, false, nil
	}
	p, err := remediation.LoadPolicy(path)
	if err == nil {
		return p, true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		def := remediation.DefaultPolicy()
		remediation.SetPolicy(def)
		return def, false, nil
	}
	return remediation.Policy{}, false, err
}

// remediationPolicyHandler serves GET /api/v1/remediation-policy.
func remediationPolicyHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, remediation.GetPolicy())
	}
}

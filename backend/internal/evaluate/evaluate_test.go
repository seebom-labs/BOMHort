package evaluate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/internal/privatevuln"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

type mockOSV struct {
	batchResp *osv.BatchResponse
	hydrated  map[string]*osv.VulnEntry
	err       error
}

func (m *mockOSV) QueryBatch(_ context.Context, _ []string) (*osv.BatchResponse, error) {
	if m.err != nil {
		return nil, m.err
	}
	if m.batchResp != nil {
		return m.batchResp, nil
	}
	return &osv.BatchResponse{}, nil
}

func (m *mockOSV) HydrateVulns(_ context.Context, _ []string) (map[string]*osv.VulnEntry, error) {
	if m.err != nil {
		return nil, m.err
	}
	if m.hydrated != nil {
		return m.hydrated, nil
	}
	return map[string]*osv.VulnEntry{}, nil
}

const sampleSPDX = `{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "sample-app",
  "documentNamespace": "https://example.com/sample-app-1.0",
  "packages": [
    {
      "name": "sample-app",
      "SPDXID": "SPDXRef-Package-Root",
      "versionInfo": "1.0.0",
      "downloadLocation": "NONE",
      "licenseConcluded": "MIT",
      "licenseDeclared": "MIT",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:golang/example.com/sample-app@1.0.0"
        }
      ]
    },
    {
      "name": "logrus",
      "SPDXID": "SPDXRef-Package-Logrus",
      "versionInfo": "1.8.1",
      "downloadLocation": "NONE",
      "licenseConcluded": "MIT",
      "licenseDeclared": "MIT",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:golang/github.com/sirupsen/logrus@1.8.1"
        }
      ]
    },
    {
      "name": "vulnerable-lib",
      "SPDXID": "SPDXRef-Package-Vuln",
      "versionInfo": "0.1.0",
      "downloadLocation": "NONE",
      "licenseConcluded": "GPL-3.0-only",
      "licenseDeclared": "GPL-3.0-only",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:golang/example.com/vuln-lib@0.1.0"
        }
      ]
    }
  ],
  "relationships": [
    {
      "spdxElementId": "SPDXRef-DOCUMENT",
      "relatedSpdxElement": "SPDXRef-Package-Root",
      "relationshipType": "DESCRIBES"
    },
    {
      "spdxElementId": "SPDXRef-Package-Root",
      "relatedSpdxElement": "SPDXRef-Package-Logrus",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-Logrus",
      "relatedSpdxElement": "SPDXRef-Package-Vuln",
      "relationshipType": "DEPENDS_ON"
    }
  ]
}`

func TestEvaluate_Basic(t *testing.T) {
	mock := &mockOSV{
		batchResp: &osv.BatchResponse{
			Results: []osv.QueryResult{
				{
					Vulns: []osv.VulnEntry{
						{ID: "GHSA-1234-5678-90ab"},
					},
				},
				{},
				{},
			},
		},
		hydrated: map[string]*osv.VulnEntry{
			"GHSA-1234-5678-90ab": {
				ID:      "GHSA-1234-5678-90ab",
				Summary: "Sample critical vulnerability",
				Aliases: []string{"CVE-2024-9999"},
				DatabaseSpecific: map[string]interface{}{
					"severity": "CRITICAL",
				},
			},
		},
	}

	opts := Options{
		SourceFile: "sample.spdx.json",
		SHA256Hash: "abc",
		OSVClient:  mock,
		FailOn:     "high",
	}

	res, err := Evaluate(context.Background(), strings.NewReader(sampleSPDX), opts)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}

	if res.SBOM.DocumentName != "sample-app" {
		t.Errorf("expected document name sample-app, got %q", res.SBOM.DocumentName)
	}
	if len(res.Packages.PackageNames) != 3 {
		t.Errorf("expected 3 packages, got %d", len(res.Packages.PackageNames))
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(res.Findings))
	}
	f := res.Findings[0]
	if f.VulnID != "GHSA-1234-5678-90ab" || f.CVEID != "CVE-2024-9999" {
		t.Errorf("finding mismatch: id=%q cve=%q", f.VulnID, f.CVEID)
	}
	if f.Severity != "CRITICAL" {
		t.Errorf("expected CRITICAL, got %s", f.Severity)
	}

	if res.Summary.PackageCount != 3 {
		t.Errorf("summary PackageCount = %d, want 3", res.Summary.PackageCount)
	}
	if res.Summary.CriticalVulns != 1 {
		t.Errorf("summary CriticalVulns = %d, want 1", res.Summary.CriticalVulns)
	}
	if res.Summary.LicenseViolations != 1 {
		t.Errorf("summary LicenseViolations = %d, want 1 (GPL-3.0-only)", res.Summary.LicenseViolations)
	}

	// Policy failed because fail_on=high and we have 1 CRITICAL
	if res.PolicyResult != "fail" {
		t.Errorf("expected policy_result fail, got %s", res.PolicyResult)
	}
	if !strings.Contains(res.PolicyReason, "critical") {
		t.Errorf("expected policy reason mentioning critical, got %q", res.PolicyReason)
	}
}

func TestEvaluate_PURLCapExceeded(t *testing.T) {
	opts := Options{
		SourceFile: "sample.spdx.json",
		MaxPURLs:   2, // sample has 3 PURLs
	}

	_, err := Evaluate(context.Background(), strings.NewReader(sampleSPDX), opts)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, ErrPURLCapExceeded) {
		t.Errorf("expected ErrPURLCapExceeded, got %v", err)
	}
}

func TestEvaluatePolicy(t *testing.T) {
	summary := dto.ScanSummary{
		PackageCount:      10,
		VulnCount:         3,
		CriticalVulns:     1,
		HighVulns:         1,
		MediumVulns:       1,
		LowVulns:          0,
		LicenseViolations: 2,
		LicenseExemptions: 1,
	}

	tests := []struct {
		failOn     string
		wantResult string
		wantErr    bool
	}{
		{"", "pass", false},
		{"none", "pass", false},
		{"critical", "fail", false},
		{"high", "fail", false},
		{"medium", "fail", false},
		{"low", "fail", false},
		{"license", "fail", false},
		{"critical,license", "fail", false},
		{"unknown-threshold", "", true},
	}

	for _, tt := range tests {
		res, _, err := EvaluatePolicy(tt.failOn, summary)
		if tt.wantErr {
			if err == nil {
				t.Errorf("failOn=%q: expected error, got nil", tt.failOn)
			}
			continue
		}
		if err != nil {
			t.Errorf("failOn=%q: unexpected error %v", tt.failOn, err)
			continue
		}
		if res != tt.wantResult {
			t.Errorf("failOn=%q: got %q, want %q", tt.failOn, res, tt.wantResult)
		}
	}

	// Test passing case
	cleanSummary := dto.ScanSummary{
		PackageCount: 10,
		VulnCount:    0,
	}
	res, reason, err := EvaluatePolicy("high", cleanSummary)
	if err != nil || res != "pass" || reason != "" {
		t.Errorf("clean summary failOn=high: got res=%q reason=%q err=%v", res, reason, err)
	}
}

func TestEvaluate_LicenseExceptions(t *testing.T) {
	rawExceptions := []byte(`{
		"version": "1.0.0",
		"blanketExceptions": [],
		"exceptions": [
			{
				"id": "test-ex-1",
				"package": "vulnerable-lib",
				"license": "GPL-3.0-only",
				"status": "approved",
				"approvedDate": "2026-01-01"
			}
		]
	}`)
	idx, err := license.ParseExceptions(rawExceptions, "inline")
	if err != nil {
		t.Fatalf("ParseExceptions: %v", err)
	}

	opts := Options{
		SourceFile: "sample.spdx.json",
		SkipOSV:    true,
		Exceptions: func() *license.ExceptionIndex { return idx },
		FailOn:     "license",
	}

	res, err := Evaluate(context.Background(), strings.NewReader(sampleSPDX), opts)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}

	if res.Summary.LicenseViolations != 0 {
		t.Errorf("expected 0 license violations with exception, got %d", res.Summary.LicenseViolations)
	}
	if res.Summary.LicenseExemptions != 1 {
		t.Errorf("expected 1 exempted package, got %d", res.Summary.LicenseExemptions)
	}
	if res.PolicyResult != "pass" {
		t.Errorf("expected policy pass, got %s (reason: %s)", res.PolicyResult, res.PolicyReason)
	}
}

func TestEvaluate_StrictOSV_QueryError(t *testing.T) {
	mock := &mockOSV{
		err: errors.New("simulated network failure"),
	}
	opts := Options{
		SourceFile: "sample.spdx.json",
		OSVClient:  mock,
		StrictOSV:  true,
		FailOn:     "critical",
	}

	_, err := Evaluate(context.Background(), strings.NewReader(sampleSPDX), opts)
	if err == nil {
		t.Fatal("expected error under StrictOSV=true when query fails, got nil")
	}
	if !errors.Is(err, ErrOSVUnavailable) {
		t.Fatalf("expected error wrapping ErrOSVUnavailable, got %v", err)
	}
}

func TestEvaluate_StrictOSV_HydrationError(t *testing.T) {
	mock := &mockOSV{
		batchResp: &osv.BatchResponse{
			Results: []osv.QueryResult{
				{Vulns: []osv.VulnEntry{{ID: "GHSA-1234"}}},
			},
		},
		err: errors.New("simulated hydration failure"),
	}
	// override QueryBatch so only HydrateVulns fails
	opts := Options{
		SourceFile: "sample.spdx.json",
		OSVClient: &mockOSVWithHydrateErr{
			batchResp:  mock.batchResp,
			hydrateErr: errors.New("hydration failed"),
		},
		StrictOSV: true,
		FailOn:    "critical",
	}

	_, err := Evaluate(context.Background(), strings.NewReader(sampleSPDX), opts)
	if err == nil {
		t.Fatal("expected error under StrictOSV=true when hydration fails, got nil")
	}
	if !errors.Is(err, ErrOSVUnavailable) {
		t.Fatalf("expected error wrapping ErrOSVUnavailable, got %v", err)
	}
}

func TestEvaluate_StrictOSV_IncompleteHydration(t *testing.T) {
	opts := Options{
		SourceFile: "sample.spdx.json",
		OSVClient: &mockOSVWithHydrateErr{
			batchResp: &osv.BatchResponse{
				Results: []osv.QueryResult{
					{Vulns: []osv.VulnEntry{{ID: "GHSA-1234"}, {ID: "GHSA-5678"}}},
				},
			},
			// only hydrates 1 of 2 IDs
			hydrated: map[string]*osv.VulnEntry{
				"GHSA-1234": {ID: "GHSA-1234"},
			},
		},
		StrictOSV: true,
		FailOn:    "critical",
	}

	_, err := Evaluate(context.Background(), strings.NewReader(sampleSPDX), opts)
	if err == nil {
		t.Fatal("expected error under StrictOSV=true when hydration is incomplete, got nil")
	}
	if !errors.Is(err, ErrOSVUnavailable) {
		t.Fatalf("expected error wrapping ErrOSVUnavailable, got %v", err)
	}
}

func TestEvaluate_Worker_BestEffortOSV(t *testing.T) {
	mock := &mockOSV{
		err: errors.New("simulated network failure"),
	}
	opts := Options{
		SourceFile: "sample.spdx.json",
		OSVClient:  mock,
		StrictOSV:  false, // worker mode: best-effort
		FailOn:     "none",
	}

	res, err := Evaluate(context.Background(), strings.NewReader(sampleSPDX), opts)
	if err != nil {
		t.Fatalf("expected best-effort success under StrictOSV=false, got error: %v", err)
	}
	if res.Summary.PackageCount != 3 {
		t.Errorf("expected 3 packages, got %d", res.Summary.PackageCount)
	}
}

type mockOSVWithHydrateErr struct {
	batchResp  *osv.BatchResponse
	hydrated   map[string]*osv.VulnEntry
	hydrateErr error
}

func (m *mockOSVWithHydrateErr) QueryBatch(_ context.Context, _ []string) (*osv.BatchResponse, error) {
	if m.batchResp != nil {
		return m.batchResp, nil
	}
	return &osv.BatchResponse{}, nil
}

func (m *mockOSVWithHydrateErr) HydrateVulns(_ context.Context, _ []string) (map[string]*osv.VulnEntry, error) {
	if m.hydrateErr != nil {
		return nil, m.hydrateErr
	}
	if m.hydrated != nil {
		return m.hydrated, nil
	}
	return map[string]*osv.VulnEntry{}, nil
}

func TestEvaluate_RejectsEmptyOrNonSBOMJSON(t *testing.T) {
	opts := Options{SourceFile: "test.json", StrictOSV: true}

	for _, invalid := range []string{"{}", `{"foo":"bar"}`, `{"version": 1}`} {
		_, err := Evaluate(context.Background(), strings.NewReader(invalid), opts)
		if !errors.Is(err, ErrInvalidSBOM) {
			t.Errorf("Evaluate(%q) error = %v, want ErrInvalidSBOM", invalid, err)
		}
	}
}

func TestScanVulnerabilities_StrictRejectsIncompleteBatch(t *testing.T) {
	mock := &mockOSV{
		batchResp: &osv.BatchResponse{
			Results: []osv.QueryResult{{}}, // 1 result for 2 PURLs
		},
	}
	purls := []string{"pkg:npm/foo@1.0.0", "pkg:npm/bar@1.0.0"}

	// Strict mode must reject incomplete batch answers
	_, err := ScanVulnerabilities(context.Background(), mock, nil, purls, true)
	if !errors.Is(err, ErrOSVUnavailable) {
		t.Fatalf("ScanVulnerabilities strict incomplete = %v, want ErrOSVUnavailable", err)
	}

	// Non-strict (worker) mode continues best effort
	findings, err := ScanVulnerabilities(context.Background(), mock, nil, purls, false)
	if err != nil {
		t.Fatalf("ScanVulnerabilities non-strict error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

func TestEvaluate_StrictOSVRequiresOSVForVulnThreshold(t *testing.T) {
	opts := Options{
		SourceFile: "sample.spdx.json",
		SkipOSV:    true,
		StrictOSV:  true,
		FailOn:     "high",
	}

	_, err := Evaluate(context.Background(), strings.NewReader(sampleSPDX), opts)
	if !errors.Is(err, ErrOSVUnavailable) {
		t.Fatalf("Evaluate with SkipOSV=true and FailOn=high error = %v, want ErrOSVUnavailable", err)
	}
}

func TestEvaluate_PrivateAdvisoriesMatchEvenWithSkipOSV(t *testing.T) {
	idx, err := privatevuln.Parse([]byte(`[{
		"id": "ACME-2026-001",
		"summary": "Private advisory",
		"database_specific": {"severity": "CRITICAL"},
		"affected": [{
			"package": {"name": "vuln-lib", "ecosystem": "Go", "purl": "pkg:golang/example.com/vuln-lib"},
			"versions": ["0.1.0"]
		}]
	}]`), "private.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	res, err := Evaluate(context.Background(), strings.NewReader(sampleSPDX), Options{
		SourceFile:   "sample.spdx.json",
		SkipOSV:      true,
		OSVClient:    &mockOSV{err: errors.New("osv must not be called")},
		PrivateVulns: idx,
		FailOn:       "critical",
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].VulnID != "ACME-2026-001" || res.Findings[0].AdvisorySource != "private" {
		t.Fatalf("findings = %+v, want ACME-2026-001 from the private source", res.Findings)
	}
	if res.PolicyResult != "fail" {
		t.Errorf("policy_result = %q, want fail for a critical private finding", res.PolicyResult)
	}

	res, err = Evaluate(context.Background(), strings.NewReader(sampleSPDX), Options{SourceFile: "sample.spdx.json", SkipOSV: true})
	if err != nil {
		t.Fatalf("Evaluate without private index: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("findings = %+v, want none without OSV or private advisories", res.Findings)
	}
}

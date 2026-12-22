package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// testJob is a job carrying all three ownership dimensions, so a test can tell
// "copied correctly" apart from "left at the zero value".
func testJob() models.IngestionJob {
	return models.IngestionJob{
		JobID:     uuid.New(),
		Cluster:   "prod-eu",
		Namespace: "payments",
		Project:   "payment-service",
		Origin:    "ci",
	}
}

func assertOwnership(t *testing.T, what, cluster, namespace, project string) {
	t.Helper()
	if cluster != "prod-eu" {
		t.Errorf("%s: cluster = %q, want prod-eu", what, cluster)
	}
	if namespace != "payments" {
		t.Errorf("%s: namespace = %q, want payments", what, namespace)
	}
	if project != "payment-service" {
		t.Errorf("%s: project = %q, want payment-service", what, project)
	}
}

func TestOwnershipOf(t *testing.T) {
	own := ownershipOf(testJob())
	assertOwnership(t, "ownershipOf", own.cluster, own.namespace, own.project)
}

func TestOwnershipAppliesToEveryRowType(t *testing.T) {
	own := ownershipOf(testJob())

	t.Run("SBOM", func(t *testing.T) {
		var m models.SBOM
		own.applySBOM(&m)
		assertOwnership(t, "SBOM", m.Cluster, m.Namespace, m.Project)
		if m.Origin != "ci" {
			t.Errorf("SBOM origin = %q, want ci", m.Origin)
		}
	})

	t.Run("SBOMPackages", func(t *testing.T) {
		var m models.SBOMPackages
		own.applyPackages(&m)
		assertOwnership(t, "SBOMPackages", m.Cluster, m.Namespace, m.Project)
	})

	t.Run("Vulnerability", func(t *testing.T) {
		var m models.Vulnerability
		own.applyVulnerability(&m)
		assertOwnership(t, "Vulnerability", m.Cluster, m.Namespace, m.Project)
	})

	t.Run("LicenseCompliance", func(t *testing.T) {
		var m models.LicenseCompliance
		own.applyLicenseCompliance(&m)
		assertOwnership(t, "LicenseCompliance", m.Cluster, m.Namespace, m.Project)
	})

	t.Run("StoredDocument", func(t *testing.T) {
		var m models.StoredDocument
		own.applyStoredDocument(&m)
		assertOwnership(t, "StoredDocument", m.Cluster, m.Namespace, m.Project)
	})

	t.Run("VEXStatement", func(t *testing.T) {
		var m models.VEXStatement
		own.applyVEXStatement(&m)
		assertOwnership(t, "VEXStatement", m.Cluster, m.Namespace, m.Project)
	})
}

// The VEX parser never sees the job, so every statement in a document has to
// be stamped. `cluster` was silently empty on all of them between #131 and
// #138 for exactly this reason.
func TestOwnershipAppliesToAllVEXStatements(t *testing.T) {
	own := ownershipOf(testJob())

	stmts := []models.VEXStatement{
		{VulnID: "CVE-2024-0001"},
		{VulnID: "CVE-2024-0002"},
		{VulnID: "CVE-2024-0003"},
	}
	own.applyVEXStatements(stmts)

	for i, s := range stmts {
		assertOwnership(t, "statement "+s.VulnID, s.Cluster, s.Namespace, s.Project)
		if stmts[i].VulnID == "" {
			t.Errorf("statement %d: stamping must not clobber other fields", i)
		}
	}
}

func TestOwnershipAppliesToEmptyVEXSlice(t *testing.T) {
	// A VEX document with no statements is valid; stamping must not panic.
	ownershipOf(testJob()).applyVEXStatements(nil)
	ownershipOf(testJob()).applyVEXStatements([]models.VEXStatement{})
}

// An unassigned job must produce unassigned rows — not stale values from
// whatever the struct happened to contain.
func TestOwnershipEmptyJobClearsFields(t *testing.T) {
	own := ownershipOf(models.IngestionJob{})

	m := models.SBOM{Cluster: "stale", Namespace: "stale", Project: "stale"}
	own.applySBOM(&m)

	if m.Cluster != "" || m.Namespace != "" || m.Project != "" {
		t.Errorf("empty job left stale values: (%q, %q, %q)", m.Cluster, m.Namespace, m.Project)
	}
}

// Stamping must only touch the three dimensions.
func TestOwnershipDoesNotClobberOtherFields(t *testing.T) {
	own := ownershipOf(testJob())

	id := uuid.New()
	m := models.SBOM{
		SBOMID:       id,
		DocumentName: "my-service",
		SourceFile:   "prod-eu/payments/payment-service/app.spdx.json",
		SHA256Hash:   "abc123",
	}
	own.applySBOM(&m)

	if m.SBOMID != id {
		t.Error("applySBOM overwrote SBOMID")
	}
	if m.DocumentName != "my-service" {
		t.Errorf("applySBOM overwrote DocumentName: %q", m.DocumentName)
	}
	if m.SourceFile != "prod-eu/payments/payment-service/app.spdx.json" {
		t.Errorf("applySBOM overwrote SourceFile: %q", m.SourceFile)
	}
	if m.SHA256Hash != "abc123" {
		t.Errorf("applySBOM overwrote SHA256Hash: %q", m.SHA256Hash)
	}
}

// DocumentNamespace (the SPDX document URI) and Namespace (the deployment
// namespace) are unrelated fields with confusingly similar names. Conflating
// them would corrupt the SBOM's identity.
func TestOwnershipDoesNotTouchSPDXDocumentNamespace(t *testing.T) {
	own := ownershipOf(testJob())

	m := models.SBOM{DocumentNamespace: "https://example.com/spdx/my-service"}
	own.applySBOM(&m)

	if m.DocumentNamespace != "https://example.com/spdx/my-service" {
		t.Errorf("applySBOM modified DocumentNamespace: %q", m.DocumentNamespace)
	}
	if m.Namespace != "payments" {
		t.Errorf("Namespace = %q, want payments", m.Namespace)
	}
}

func TestOwnershipCarriesUploadedBy(t *testing.T) {
	job := testJob()
	job.UploadedBy = "ci-pipeline"

	own := ownershipOf(job)
	var m models.SBOM
	own.applySBOM(&m)

	if m.UploadedBy != "ci-pipeline" {
		t.Errorf("UploadedBy = %q, want ci-pipeline", m.UploadedBy)
	}
}

func TestOwnershipWorkloadIdentity(t *testing.T) {
	job := models.IngestionJob{
		Cluster:      "prod-eu",
		Namespace:    "payments",
		WorkloadKind: "Deployment",
		WorkloadName: "payment-service",
		WorkloadUID:  "k8s-uid-999",
	}

	own := ownershipOf(job)
	// Project defaults to WorkloadName when not explicitly set
	if own.project != "payment-service" {
		t.Errorf("own.project = %q, want payment-service (defaulted from WorkloadName)", own.project)
	}

	var sbom models.SBOM
	own.applySBOM(&sbom)
	if sbom.WorkloadKind != "Deployment" {
		t.Errorf("sbom.WorkloadKind = %q, want Deployment", sbom.WorkloadKind)
	}
	if sbom.WorkloadName != "payment-service" {
		t.Errorf("sbom.WorkloadName = %q, want payment-service", sbom.WorkloadName)
	}
	if sbom.WorkloadUID != "k8s-uid-999" {
		t.Errorf("sbom.WorkloadUID = %q, want k8s-uid-999", sbom.WorkloadUID)
	}
	if sbom.Project != "payment-service" {
		t.Errorf("sbom.Project = %q, want payment-service", sbom.Project)
	}

	// When project is explicitly set, it is not overridden
	jobWithProject := models.IngestionJob{
		Project:      "custom-project",
		WorkloadKind: "StatefulSet",
		WorkloadName: "db-node",
		WorkloadUID:  "k8s-uid-111",
	}
	ownExplicit := ownershipOf(jobWithProject)
	if ownExplicit.project != "custom-project" {
		t.Errorf("ownExplicit.project = %q, want custom-project", ownExplicit.project)
	}
	var sbomExplicit models.SBOM
	ownExplicit.applySBOM(&sbomExplicit)
	if sbomExplicit.Project != "custom-project" {
		t.Errorf("sbomExplicit.Project = %q, want custom-project", sbomExplicit.Project)
	}
	if sbomExplicit.WorkloadName != "db-node" {
		t.Errorf("sbomExplicit.WorkloadName = %q, want db-node", sbomExplicit.WorkloadName)
	}
}

func TestWithProducerIdentifiers_PrecedenceAndConflictWarning(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	// Explicit cluster wins and logs a conflict warning; empty namespace and
	// project are filled from k8s_namespace and k8s_workload_name.
	job := models.IngestionJob{Cluster: "explicit-cluster"}
	own := ownershipOf(job).withProducerIdentifiers(map[string]string{
		"k8s_cluster":       "doc-cluster",
		"k8s_namespace":     "payments",
		"k8s_workload_name": "checkout-api",
		"image":             "registry.example/checkout-api:1.2",
	})

	if own.cluster != "explicit-cluster" {
		t.Errorf("cluster = %q, want explicit-cluster", own.cluster)
	}
	if own.namespace != "payments" {
		t.Errorf("namespace = %q, want payments", own.namespace)
	}
	if own.project != "checkout-api" {
		t.Errorf("project = %q, want checkout-api", own.project)
	}
	if !strings.Contains(buf.String(), "conflicts with explicit cluster") {
		t.Errorf("expected conflict warning in log, got %q", buf.String())
	}
	var sbom models.SBOM
	own.applySBOM(&sbom)
	if sbom.ProducerIdentifiers["k8s_cluster"] != "doc-cluster" ||
		sbom.ProducerIdentifiers["k8s_namespace"] != "payments" ||
		sbom.ProducerIdentifiers["image"] != "registry.example/checkout-api:1.2" {
		t.Errorf("producer identifiers did not preserve the document values: %#v", sbom.ProducerIdentifiers)
	}

	// Explicit cluster with control chars still wins, and conflict warning is sanitized.
	buf.Reset()
	explicitDirty := ownershipOf(models.IngestionJob{Cluster: "explicit\nforged"}).withProducerIdentifiers(map[string]string{
		"k8s_cluster": "doc-cluster",
	})
	if explicitDirty.cluster != "explicit\nforged" {
		t.Errorf("cluster = %q, want explicit\\nforged", explicitDirty.cluster)
	}
	if strings.Contains(buf.String(), "\nforged") {
		t.Errorf("conflict warning contained unstripped newline: %q", buf.String())
	}

	// Oversized (>200 bytes, including multi-byte UTF-8 <=200 runes) or
	// control-char values are ignored; workload_kind is canonicalized and
	// invalid workload_uid is rejected.
	badOwn := ownershipOf(models.IngestionJob{}).withProducerIdentifiers(map[string]string{
		"k8s_cluster":       strings.Repeat("é", 101), // 101 runes, 202 bytes
		"k8s_namespace":     "bad\x1b\nnamespace",
		"k8s_workload_kind": "deployment",
		"k8s_workload_name": "ok-service",
		"k8s_workload_uid":  "not-a-uuid",
		"image":             strings.Repeat("x", 2000017),
	})
	if badOwn.cluster != "" {
		t.Errorf("expected >200-byte k8s_cluster to be ignored, got %q", badOwn.cluster)
	}
	if badOwn.namespace != "" {
		t.Errorf("expected control-char k8s_namespace to be ignored, got %q", badOwn.namespace)
	}
	if badOwn.workloadKind != "Deployment" {
		t.Errorf("workloadKind = %q, want Deployment", badOwn.workloadKind)
	}
	if badOwn.workloadUID != "" {
		t.Errorf("expected invalid k8s_workload_uid to be ignored, got %q", badOwn.workloadUID)
	}
	if badOwn.project != "ok-service" || badOwn.workloadName != "ok-service" {
		t.Errorf("expected ok-service, got project=%q workloadName=%q", badOwn.project, badOwn.workloadName)
	}
	for _, key := range []string{"k8s_cluster", "k8s_namespace", "image"} {
		if _, ok := badOwn.producerIdentifiers[key]; ok {
			t.Errorf("invalid producer identifier %s was retained", key)
		}
	}
	if badOwn.producerIdentifiers["k8s_workload_uid"] != "not-a-uuid" {
		t.Error("valid-length producer claim must be retained even if not a valid workload UID")
	}
	if strings.Contains(buf.String(), "bad\x1b") || strings.Contains(buf.String(), strings.Repeat("x", 201)) {
		t.Error("invalid producer identifier value leaked into log")
	}
}

func TestProducerIdentifierLengthLimit(t *testing.T) {
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{strings.Repeat("a", 200), true},
		{strings.Repeat("a", 201), false},
		{strings.Repeat("é", 100), true},
		{strings.Repeat("é", 101), false},
		{"control\x1b", false},
		{"", false},
	} {
		if got := validProducerIdentifier(tc.value); got != tc.valid {
			t.Errorf("validProducerIdentifier(%q) = %v, want %v", tc.value, got, tc.valid)
		}
	}
}

func TestProducerImageIdentifierLengthLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
		valid bool
	}{
		{"long reference", "registry.example/" + strings.Repeat("a", 300), true},
		{"maximum bytes", strings.Repeat("a", 1024), true},
		{"over maximum bytes", strings.Repeat("a", 1025), false},
		{"maximum multibyte", strings.Repeat("é", 512), true},
		{"over maximum multibyte", strings.Repeat("é", 513), false},
		{"control character", "registry.example/image\x1b", false},
		{"newline", "registry.example/image\n", false},
		{"space", "registry.example/image tag", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			own := ownershipOf(models.IngestionJob{}).withProducerIdentifiers(map[string]string{
				"image": tc.value,
			})
			value, retained := own.producerIdentifiers["image"]
			if retained != tc.valid || retained && value != tc.value {
				t.Errorf("image retained = %v, want %v; value changed = %v", retained, tc.valid, value != tc.value)
			}
		})
	}
}

func TestWithProducerIdentifiers_WaybillFixtureEndToEnd(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "sbom", "testdata", "waybill_alpine_cdx_1_6.cdx.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	own := resolveSBOMOwnership(models.IngestionJob{}, raw)

	var sbom models.SBOM
	own.applySBOM(&sbom)
	var doc models.StoredDocument
	own.applyStoredDocument(&doc)

	if sbom.Cluster != "prod-eu-1" || doc.Cluster != "prod-eu-1" {
		t.Errorf("cluster: sbom=%q doc=%q, want prod-eu-1", sbom.Cluster, doc.Cluster)
	}
	if sbom.Namespace != "payments" || doc.Namespace != "payments" {
		t.Errorf("namespace: sbom=%q doc=%q, want payments", sbom.Namespace, doc.Namespace)
	}
	if sbom.Project != "checkout-api" || doc.Project != "checkout-api" {
		t.Errorf("project: sbom=%q doc=%q, want checkout-api", sbom.Project, doc.Project)
	}
	if sbom.WorkloadKind != "Deployment" || sbom.WorkloadName != "checkout-api" || sbom.WorkloadUID != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("workload identity = (%q, %q, %q)", sbom.WorkloadKind, sbom.WorkloadName, sbom.WorkloadUID)
	}
	if got := sbom.ProducerIdentifiers; got["k8s_cluster"] != "prod-eu-1" ||
		got["k8s_namespace"] != "payments" || got["k8s_workload_kind"] != "Deployment" ||
		got["k8s_workload_name"] != "checkout-api" ||
		got["k8s_workload_uid"] != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("producer identifiers = %#v", got)
	}
}

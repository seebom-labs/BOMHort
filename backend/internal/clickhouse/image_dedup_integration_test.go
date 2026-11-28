package clickhouse

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCloneImageSBOMCopiesRelatedRowsAndIsIdempotent(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sourceID := uuid.New()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	identity, err := json.Marshal([]string{digest, "registry.example/target", "target-cluster", "team", "app", "ci", "", "", ""})
	if err != nil {
		t.Fatal(err)
	}
	targetID := uuid.NewSHA1(uuid.NameSpaceURL, identity)
	for _, table := range []string{"sbom_packages", "vulnerabilities", "license_compliance", "document_store", "vex_statements", "sboms"} {
		table := table
		t.Cleanup(func() {
			if err := c.Conn.Exec(context.Background(), "ALTER TABLE "+table+" DELETE WHERE sbom_id IN (?, ?) SETTINGS mutations_sync = 1", sourceID, targetID); err != nil {
				t.Errorf("cleanup %s: %v", table, err)
			}
		})
	}

	now := time.Now()
	source := models.SBOM{
		IngestedAt: now, SBOMID: sourceID, SourceFile: "test-source.json",
		SPDXVersion: "SPDX-2.3", DocumentName: "clone-test", SHA256Hash: strings.Repeat("a", 64),
		CreationDate: now, CreatorTools: []string{}, Tags: []string{}, QualityFlags: []string{},
		ProducerIdentifiers: map[string]string{"k8s_cluster": "producer-cluster", "image": "registry.example/source"},
		Cluster:             "source-cluster", ImageRef: "registry.example/source",
		ImageDigest: digest,
	}
	if err := c.InsertSBOM(ctx, &source); err != nil {
		t.Fatal(err)
	}
	packages := models.SBOMPackages{
		IngestedAt: now, SBOMID: sourceID, SourceFile: source.SourceFile,
		PackageSPDXIDs: []string{"SPDXRef-Root"}, PackageNames: []string{"root"},
		PackageVersions: []string{"1"}, PackagePURLs: []string{"pkg:generic/root@1"},
		PackageLicenses: []string{"MIT"}, PackageLicenseSources: []string{"declared"},
		PackageDepths: []uint16{0}, Cluster: source.Cluster, ImageDigest: digest,
	}
	if err := c.InsertSBOMPackages(ctx, &packages); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{{
		DiscoveredAt: now, SBOMID: sourceID, SourceFile: source.SourceFile,
		PURL: "pkg:generic/root@1", VulnID: "GHSA-test-0000", Severity: "HIGH",
		CWEIDs:  []string{"CWE-79"},
		Cluster: source.Cluster, ImageDigest: digest,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertLicenseCompliance(ctx, []models.LicenseCompliance{{
		CheckedAt: now, SBOMID: sourceID, SourceFile: source.SourceFile,
		LicenseID: "MIT", Category: "permissive", PackageCount: 1, Cluster: source.Cluster,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertStoredDocument(ctx, &models.StoredDocument{
		StoredAt: now, SBOMID: sourceID, Cluster: source.Cluster, SourceFile: source.SourceFile,
		StorageBackend: "fs", StorageRef: "fs://test/source", SHA256Hash: strings.Repeat("a", 64),
		SizeBytes: 1, ContentType: "application/json",
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertVEXStatements(ctx, []models.VEXStatement{{
		IngestedAt: now, VEXID: uuid.New(), DocumentID: "test-vex", SourceFile: "test.vex.json",
		SBOMID: sourceID.String(), ProductPURL: "pkg:generic/root@1", VulnID: "GHSA-test-0000",
		Status: models.VEXStatusNotAffected, VEXTimestamp: now, Cluster: source.Cluster,
	}}); err != nil {
		t.Fatal(err)
	}

	ref := ImageSBOMRef{SBOMID: sourceID}
	id, err := c.CloneImageSBOM(ctx, ref, digest, "registry.example/target", "", "", "target-cluster", "team", "app", "", "ci", "ci-key", []string{"fleet"}, "", "", "")
	if err != nil {
		t.Fatalf("CloneImageSBOM: %v", err)
	}
	if id != targetID.String() {
		t.Fatalf("clone ID = %s, want deterministic %s", id, targetID)
	}
	clonedVulns, err := c.QuerySBOMVulnerabilities(ctx, id, "", "", "")
	if err != nil {
		t.Fatalf("query cloned vulnerabilities: %v", err)
	}
	if len(clonedVulns) != 1 || len(clonedVulns[0].CWEIDs) != 1 || clonedVulns[0].CWEIDs[0] != "CWE-79" {
		t.Errorf("cloned CWE IDs = %+v, want [CWE-79]", clonedVulns)
	}
	if err := c.Conn.Exec(ctx, "ALTER TABLE sbom_packages DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", targetID); err != nil {
		t.Fatalf("remove cloned package row for retry check: %v", err)
	}
	retryID, err := c.CloneImageSBOM(ctx, ref, digest, "registry.example/target", "", "", "target-cluster", "team", "app", "", "ci", "ci-key", []string{"fleet"}, "", "", "")
	if err != nil {
		t.Fatalf("CloneImageSBOM retry: %v", err)
	}
	var uploadedBy string
	if err := c.Conn.QueryRow(ctx, "SELECT uploaded_by FROM sboms FINAL WHERE sbom_id = ?", targetID).Scan(&uploadedBy); err != nil {
		t.Fatalf("read cloned uploaded_by: %v", err)
	}
	if uploadedBy != "ci-key" {
		t.Errorf("cloned uploaded_by = %q, want ci-key", uploadedBy)
	}
	if retryID != id {
		t.Fatalf("retry ID = %s, want %s", retryID, id)
	}

	for _, table := range []string{"sbom_packages", "vulnerabilities", "license_compliance", "document_store", "vex_statements", "sboms"} {
		var count uint64
		if err := c.Conn.QueryRow(ctx, "SELECT count() FROM "+table+" FINAL WHERE sbom_id = ?", targetID).Scan(&count); err != nil {
			t.Fatalf("count cloned %s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("cloned %s rows = %d, want 1", table, count)
		}
	}
	var imageRef, cluster, origin string
	var producerIdentifiers map[string]string
	if err := c.Conn.QueryRow(ctx, "SELECT image_ref, cluster, origin, producer_identifiers FROM sboms FINAL WHERE sbom_id = ?", targetID).Scan(&imageRef, &cluster, &origin, &producerIdentifiers); err != nil {
		t.Fatal(err)
	}
	if imageRef != "registry.example/target" || cluster != "target-cluster" || origin != "ci" {
		t.Errorf("clone identity = %q / %q / %q", imageRef, cluster, origin)
	}
	if producerIdentifiers["k8s_cluster"] != "producer-cluster" || producerIdentifiers["image"] != "registry.example/source" {
		t.Errorf("cloned producer identifiers = %#v", producerIdentifiers)
	}
	detail, err := c.QueryImage(ctx, digest, 1, 10)
	if err != nil {
		t.Fatalf("QueryImage: %v", err)
	}
	found := false
	for _, item := range detail.SBOMs {
		if item.SBOMID == id && item.Origin != "ci" {
			t.Errorf("image detail origin = %q, want ci", item.Origin)
		}
		found = found || item.SBOMID == id
	}
	if !found {
		t.Errorf("QueryImage omitted cloned SBOM %s", id)
	}
}

func TestCloneImageSBOM_TwoWorkloadsSharingImage(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sourceID := uuid.New()
	digest := "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	now := time.Now()
	source := models.SBOM{
		IngestedAt: now, SBOMID: sourceID, SourceFile: "test-source-workloads.json",
		SPDXVersion: "SPDX-2.3", DocumentName: "workload-share-test", SHA256Hash: strings.Repeat("b", 64),
		CreationDate: now, CreatorTools: []string{}, Tags: []string{}, QualityFlags: []string{},
		Cluster: "k8s-prod", ImageRef: "registry.example/service:v1",
		ImageDigest: digest,
	}
	if err := c.InsertSBOM(ctx, &source); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Conn.Exec(context.Background(), "ALTER TABLE sboms DELETE WHERE image_digest = ? SETTINGS mutations_sync = 1", digest)
	})

	ref := ImageSBOMRef{SBOMID: sourceID}
	// Workload 1: Deployment payment-worker
	id1, err := c.CloneImageSBOM(ctx, ref, digest, "registry.example/service:v1", "", "", "k8s-prod", "payments", "payment-system", "", "cluster-scan", "", nil, "Deployment", "payment-worker", "uid-1111")
	if err != nil {
		t.Fatalf("CloneImageSBOM workload 1: %v", err)
	}

	// Workload 2: CronJob payment-sync (same image, cluster, namespace, project, origin)
	id2, err := c.CloneImageSBOM(ctx, ref, digest, "registry.example/service:v1", "", "", "k8s-prod", "payments", "payment-system", "", "cluster-scan", "", nil, "CronJob", "payment-sync", "uid-2222")
	if err != nil {
		t.Fatalf("CloneImageSBOM workload 2: %v", err)
	}

	if id1 == id2 {
		t.Fatalf("expected distinct clone IDs for different workloads sharing an image, got both %s", id1)
	}

	// Verify FindImageByDigestOwner distinguishes workloads
	owner1, err := c.FindImageByDigestOwner(ctx, digest, "registry.example/service:v1", "k8s-prod", "payments", "payment-system", "cluster-scan", "Deployment", "payment-worker", "uid-1111")
	if err != nil || owner1 == nil {
		t.Fatalf("FindImageByDigestOwner workload 1: err=%v, owner=%v", err, owner1)
	}
	if owner1.WorkloadKind != "Deployment" || owner1.WorkloadName != "payment-worker" || owner1.WorkloadUID != "uid-1111" {
		t.Errorf("workload 1 mismatch: %+v", owner1)
	}

	owner2, err := c.FindImageByDigestOwner(ctx, digest, "registry.example/service:v1", "k8s-prod", "payments", "payment-system", "cluster-scan", "CronJob", "payment-sync", "uid-2222")
	if err != nil || owner2 == nil {
		t.Fatalf("FindImageByDigestOwner workload 2: err=%v, owner=%v", err, owner2)
	}
	if owner2.WorkloadKind != "CronJob" || owner2.WorkloadName != "payment-sync" || owner2.WorkloadUID != "uid-2222" {
		t.Errorf("workload 2 mismatch: %+v", owner2)
	}
}

func TestCloneSBOMByContentHashWithoutImageDigest(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	hash := strings.Repeat("b", 64)
	sourceID := uuid.New()
	identity, err := json.Marshal([]string{hash, "", "target-cluster", "team", "worker", "ci", "", "", ""})
	if err != nil {
		t.Fatal(err)
	}
	targetID := uuid.NewSHA1(uuid.NameSpaceURL, identity)
	for _, table := range []string{"sbom_packages", "vulnerabilities", "license_compliance", "document_store", "vex_statements", "sboms"} {
		table := table
		t.Cleanup(func() {
			if err := c.Conn.Exec(context.Background(), "ALTER TABLE "+table+" DELETE WHERE sbom_id IN (?, ?) SETTINGS mutations_sync = 1", sourceID, targetID); err != nil {
				t.Errorf("cleanup %s: %v", table, err)
			}
		})
	}

	now := time.Now()
	source := models.SBOM{
		IngestedAt: now, SBOMID: sourceID, SourceFile: "host-scan.json",
		SPDXVersion: "SPDX-2.3", DocumentName: "host-test", SHA256Hash: hash,
		CreationDate: now, CreatorTools: []string{}, Tags: []string{}, QualityFlags: []string{},
		Cluster: "source-cluster", Namespace: "team", Project: "web",
	}
	if err := c.InsertSBOM(ctx, &source); err != nil {
		t.Fatal(err)
	}
	packages := models.SBOMPackages{
		IngestedAt: now, SBOMID: sourceID, SourceFile: source.SourceFile,
		PackageSPDXIDs: []string{"SPDXRef-Root"}, PackageNames: []string{"root"},
		PackageVersions: []string{"1"}, PackagePURLs: []string{"pkg:generic/root@1"},
		PackageLicenses: []string{"MIT"}, PackageLicenseSources: []string{"declared"},
		PackageDepths: []uint16{0}, Cluster: source.Cluster, Namespace: source.Namespace, Project: source.Project,
	}
	if err := c.InsertSBOMPackages(ctx, &packages); err != nil {
		t.Fatal(err)
	}
	pendingID := uuid.New()
	if err := c.EnqueueJobs(ctx, []models.IngestionJob{{
		CreatedAt: now, JobID: pendingID, SourceFile: "pending.json", SHA256Hash: hash,
		Cluster: "source-cluster", Namespace: "team", Project: "web",
	}}); err != nil {
		t.Fatalf("EnqueueJobs: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Conn.Exec(context.Background(), "ALTER TABLE ingestion_queue DELETE WHERE job_id = ? SETTINGS mutations_sync = 1", pendingID); err != nil {
			t.Errorf("cleanup pending job: %v", err)
		}
	})

	owner, err := c.FindSBOMByHashOwner(ctx, hash, "source-cluster", "team", "web", "")
	if err != nil || owner == nil || owner.SBOMID != sourceID {
		t.Fatalf("FindSBOMByHashOwner = %+v, err %v; want source %s", owner, err, sourceID)
	}
	wrongOrigin, err := c.FindSBOMByHashOwner(ctx, hash, "source-cluster", "team", "web", "ci")
	if err != nil || wrongOrigin != nil {
		t.Fatalf("FindSBOMByHashOwner with other origin = %+v, err %v; want nil", wrongOrigin, err)
	}
	pending, err := c.FindPendingSBOMJob(ctx, hash, "source-cluster", "team", "web", "")
	if err != nil || pending == nil || pending.JobID != pendingID {
		t.Fatalf("FindPendingSBOMJob = %+v, err %v; want job %s", pending, err, pendingID)
	}
	pendingOtherOrigin, err := c.FindPendingSBOMJob(ctx, hash, "source-cluster", "team", "web", "ci")
	if err != nil || pendingOtherOrigin != nil {
		t.Fatalf("FindPendingSBOMJob with other origin = %+v, err %v; want nil", pendingOtherOrigin, err)
	}

	clonedID, err := c.CloneImageSBOM(ctx, *owner, "", "", "", "", "target-cluster", "team", "worker", "", "ci", "", []string{"fleet"}, "", "", "")
	if err != nil {
		t.Fatalf("CloneImageSBOM: %v", err)
	}
	if clonedID != targetID.String() {
		t.Fatalf("clone ID = %s, want deterministic %s", clonedID, targetID)
	}
	clonedOwner, err := c.FindSBOMByHashOwner(ctx, hash, "target-cluster", "team", "worker", "ci")
	if err != nil || clonedOwner == nil || clonedOwner.SBOMID != targetID {
		t.Fatalf("cloned owner = %+v, err %v; want target %s", clonedOwner, err, targetID)
	}
}

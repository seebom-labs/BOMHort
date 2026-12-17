package clickhouse

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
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
		ExtraFields: map[string][]string{"owner_contact": {"team-a@example.com"}},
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
	id, err := c.CloneImageSBOM(ctx, ref, digest, digest, "registry.example/target", "", "", "target-cluster", "team", "app", "", "ci", "ci-key", []string{"fleet"}, "", "", "")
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
	retryID, err := c.CloneImageSBOM(ctx, ref, digest, digest, "registry.example/target", "", "", "target-cluster", "team", "app", "", "ci", "ci-key", []string{"fleet"}, "", "", "")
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
	// Document-derived fields come from the source SBOM, not the new identity.
	var extra map[string][]string
	if err := c.Conn.QueryRow(ctx, "SELECT extra_fields FROM sboms FINAL WHERE sbom_id = ?", targetID).Scan(&extra); err != nil {
		t.Fatal(err)
	}
	if got := extra["owner_contact"]; len(got) != 1 || got[0] != "team-a@example.com" {
		t.Errorf("cloned extra_fields = %v, want owner_contact copied from the source", extra)
	}
	sbomDetail, err := c.QuerySBOMDetail(ctx, id)
	if err != nil {
		t.Fatalf("QuerySBOMDetail: %v", err)
	}
	if sbomDetail.Cluster != "target-cluster" || sbomDetail.Origin != "ci" ||
		sbomDetail.ImageRef != "registry.example/target" || sbomDetail.ImageDigest != digest ||
		len(sbomDetail.ExtraFields["owner_contact"]) != 1 || sbomDetail.ExtraFields["owner_contact"][0] != "team-a@example.com" {
		t.Errorf("SBOM detail lost identity or extra fields: %+v", sbomDetail)
	}
	list, err := c.QuerySBOMsByImage(ctx, 1, 10, "clone-test", "app", "", "ci", "", "", "", 0, digest, "registry.example/target",
		ExtraFieldFilter{Name: "owner_contact", Value: "team-a@example.com"})
	if err != nil {
		t.Fatalf("QuerySBOMsByImage with combined filters: %v", err)
	}
	if len(list.Data) != 1 || list.Data[0].SBOMID != id {
		t.Errorf("combined filters returned %+v, want cloned SBOM %s", list.Data, id)
	}
	noMatch, err := c.QuerySBOMsByImage(ctx, 1, 10, "clone-test", "app", "", "ci", "", "", "", 0, digest, "registry.example/target",
		ExtraFieldFilter{Name: "owner_contact", Value: "other@example.com"})
	if err != nil {
		t.Fatalf("QuerySBOMsByImage with mismatched extra field: %v", err)
	}
	if len(noMatch.Data) != 0 {
		t.Errorf("combined filters included a mismatched extra field: %+v", noMatch.Data)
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
	id1, err := c.CloneImageSBOM(ctx, ref, digest, digest, "registry.example/service:v1", "", "", "k8s-prod", "payments", "payment-system", "", "cluster-scan", "", nil, "Deployment", "payment-worker", "uid-1111")
	if err != nil {
		t.Fatalf("CloneImageSBOM workload 1: %v", err)
	}

	// Workload 2: CronJob payment-sync (same image, cluster, namespace, project, origin)
	id2, err := c.CloneImageSBOM(ctx, ref, digest, digest, "registry.example/service:v1", "", "", "k8s-prod", "payments", "payment-system", "", "cluster-scan", "", nil, "CronJob", "payment-sync", "uid-2222")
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

func TestCloneSBOMByContentHashWithoutImageDigestSeeded(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	hash := strings.Repeat("c", 64)
	otherHash := strings.Repeat("d", 64)
	sourceID := uuid.New()
	otherVersionID := uuid.New()
	workerVEXTargetID := uuid.New()
	vexID := uuid.New()
	feedVEXID := uuid.New()
	identity, err := json.Marshal([]string{hash, "", "target-cluster", "team", "worker", "ci", "Deployment", "worker-api", "uid-worker"})
	if err != nil {
		t.Fatal(err)
	}
	targetID := uuid.NewSHA1(uuid.NameSpaceURL, identity)
	for _, table := range []string{"sbom_packages", "vulnerabilities", "license_compliance", "document_store", "vex_statements", "crypto_assets", "crypto_documents", "sboms"} {
		table := table
		t.Cleanup(func() {
			if err := c.Conn.Exec(context.Background(), "ALTER TABLE "+table+" DELETE WHERE sbom_id IN (?, ?, ?, ?) SETTINGS mutations_sync = 1", sourceID, targetID, otherVersionID, workerVEXTargetID); err != nil {
				t.Errorf("cleanup %s: %v", table, err)
			}
		})
	}

	now := time.Now()
	older := models.SBOM{
		IngestedAt: now.Add(-time.Hour), SBOMID: otherVersionID, SourceFile: "host-scan-v1.json",
		SPDXVersion: "SPDX-2.3", DocumentName: "host-test", SHA256Hash: otherHash,
		CreationDate: now.Add(-time.Hour), CreatorTools: []string{}, Tags: []string{}, QualityFlags: []string{},
		SourceRepo: "https://github.com/example/source-only", SourceRef: "v1.0.0",
		Cluster: "other-cluster", Namespace: "team", Project: "legacy",
	}
	if err := c.InsertSBOM(ctx, &older); err != nil {
		t.Fatal(err)
	}
	source := models.SBOM{
		IngestedAt: now, SBOMID: sourceID, SourceFile: "host-scan.json",
		SPDXVersion: "SPDX-2.3", DocumentName: "host-test", SHA256Hash: hash,
		CreationDate: now, CreatorTools: []string{}, Tags: []string{"source-only"}, QualityFlags: []string{},
		Parent: "source-parent", SourceRepo: "https://github.com/example/source-only", SourceRef: "main",
		Cluster: "source-cluster", Namespace: "team", Project: "web",
		WorkloadKind: "Deployment", WorkloadName: "web-api", WorkloadUID: "uid-web",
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
	cryptoAssets := []cbom.Asset{{
		Ref: "rsa-1", Name: "RSA-2048",
		Properties: cbom.CryptoProperties{AssetType: "algorithm"},
	}}
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{
		{
			DiscoveredAt: now, SBOMID: otherVersionID, SourceFile: older.SourceFile,
			PURL: "pkg:generic/root@1", VulnID: "CVE-2024-0001", Severity: "HIGH",
			CWEIDs: []string{"CWE-79"}, Cluster: older.Cluster, Namespace: older.Namespace, Project: older.Project,
		},
		{
			DiscoveredAt: now, SBOMID: sourceID, SourceFile: source.SourceFile,
			PURL: "pkg:generic/root@1", VulnID: "CVE-2024-0001", Severity: "HIGH",
			CWEIDs: []string{"CWE-79"}, Cluster: source.Cluster, Namespace: source.Namespace, Project: source.Project,
		},
	}); err != nil {
		t.Fatalf("InsertVulnerabilities: %v", err)
	}
	if err := c.InsertCrypto(ctx, sourceID, now, source.Cluster, source.Namespace, source.Project, cryptoAssets, cbom.Evidence{}); err != nil {
		t.Fatalf("InsertCrypto: %v", err)
	}
	if err := c.InsertVEXStatements(ctx, []models.VEXStatement{
		{
			VEXID:        vexID,
			DocumentID:   "https://example.com/vex/uploaded",
			SourceFile:   "uploaded.openvex.json",
			SBOMID:       sourceID.String(),
			ProductPURL:  models.VEXProductWide,
			VulnID:       "CVE-2024-0001",
			Status:       "not_affected",
			VEXTimestamp: now,
			IngestedAt:   now,
			Cluster:      source.Cluster,
			Namespace:    source.Namespace,
			Project:      source.Project,
		},
		{
			VEXID:        feedVEXID,
			DocumentID:   "osv-feed",
			SourceFile:   "osv-feed",
			SBOMID:       sourceID.String(),
			ProductPURL:  "pkg:generic/root@1",
			VulnID:       "CVE-2024-0002",
			Status:       "not_affected",
			Role:         "advisory-feed",
			VEXTimestamp: now,
			IngestedAt:   now,
			Cluster:      source.Cluster,
			Namespace:    source.Namespace,
			Project:      source.Project,
		},
	}); err != nil {
		t.Fatalf("InsertVEXStatements: %v", err)
	}
	baseTime := now.Truncate(time.Millisecond)
	doneEarlierID := uuid.New()
	failedEarlierID := uuid.New()
	earlierVEXID := uuid.New()
	pendingID := uuid.New()
	laterPendingID := uuid.New()
	tieHash := strings.Repeat("e", 64)
	smallTieID, largeTieID := uuid.New(), uuid.New()
	if smallTieID.String() > largeTieID.String() {
		smallTieID, largeTieID = largeTieID, smallTieID
	}

	doneEarlierJob := models.IngestionJob{
		CreatedAt: baseTime.Add(-3 * time.Second), JobID: doneEarlierID, SourceFile: "done-earlier.json", SHA256Hash: hash,
		JobType: models.JobTypeSBOM, Cluster: "other-cluster", Namespace: "team", Project: "done-earlier",
	}
	failedEarlierJob := models.IngestionJob{
		CreatedAt: baseTime.Add(-2 * time.Second), JobID: failedEarlierID, SourceFile: "failed-earlier.json", SHA256Hash: hash,
		JobType: models.JobTypeSBOM, Cluster: "other-cluster", Namespace: "team", Project: "failed-earlier",
	}
	earlierVEXJob := models.IngestionJob{
		CreatedAt: baseTime.Add(-time.Second), JobID: earlierVEXID, SourceFile: "earlier.openvex.json", SHA256Hash: hash,
		JobType: models.JobTypeVEX, Cluster: "other-cluster", Namespace: "team", Project: "vex-earlier",
	}
	earlierJob := models.IngestionJob{
		CreatedAt: baseTime, JobID: pendingID, SourceFile: "pending.json", SHA256Hash: hash,
		JobType: models.JobTypeSBOM, Cluster: "source-cluster", Namespace: "team", Project: "web",
		WorkloadKind: "Deployment", WorkloadName: "web-api", WorkloadUID: "uid-web",
	}
	laterJob := models.IngestionJob{
		CreatedAt: baseTime.Add(time.Second), JobID: laterPendingID, SourceFile: "later.json", SHA256Hash: hash,
		JobType: models.JobTypeSBOM, Cluster: "target-cluster", Namespace: "team", Project: "worker",
	}
	smallTieJob := models.IngestionJob{
		CreatedAt: baseTime, JobID: smallTieID, SourceFile: "tie-small.json", SHA256Hash: tieHash,
		JobType: models.JobTypeSBOM, Cluster: "target-cluster", Namespace: "team", Project: "tie-small",
	}
	largeTieJob := models.IngestionJob{
		CreatedAt: baseTime, JobID: largeTieID, SourceFile: "tie-large.json", SHA256Hash: tieHash,
		JobType: models.JobTypeSBOM, Cluster: "target-cluster", Namespace: "team", Project: "tie-large",
	}
	allJobIDs := []uuid.UUID{doneEarlierID, failedEarlierID, earlierVEXID, pendingID, laterPendingID, smallTieID, largeTieID}
	if err := c.EnqueueJobs(ctx, []models.IngestionJob{
		doneEarlierJob, failedEarlierJob, earlierVEXJob, earlierJob, laterJob, smallTieJob, largeTieJob,
	}); err != nil {
		t.Fatalf("EnqueueJobs: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Conn.Exec(context.Background(), "ALTER TABLE ingestion_queue DELETE WHERE job_id IN (?) SETTINGS mutations_sync = 1", allJobIDs); err != nil {
			t.Errorf("cleanup pending jobs: %v", err)
		}
	})
	doneEarlierJob.Version = doneEarlierJob.CreatedAt
	if err := c.CompleteJob(ctx, doneEarlierJob); err != nil {
		t.Fatalf("CompleteJob(doneEarlier): %v", err)
	}
	failedEarlierJob.Version = failedEarlierJob.CreatedAt
	if err := c.FailJob(ctx, failedEarlierJob, "synthetic prior failure"); err != nil {
		t.Fatalf("FailJob(failedEarlier): %v", err)
	}

	owner, err := c.FindSBOMByHashOwner(ctx, hash, "source-cluster", "team", "web", "", "Deployment", "web-api", "uid-web")
	if err != nil || owner == nil || owner.SBOMID != sourceID {
		t.Fatalf("FindSBOMByHashOwner = %+v, err %v; want source %s", owner, err, sourceID)
	}
	wrongOrigin, err := c.FindSBOMByHashOwner(ctx, hash, "source-cluster", "team", "web", "ci", "Deployment", "web-api", "uid-web")
	if err != nil || wrongOrigin != nil {
		t.Fatalf("FindSBOMByHashOwner with other origin = %+v, err %v; want nil", wrongOrigin, err)
	}
	wrongWorkload, err := c.FindSBOMByHashOwner(ctx, hash, "source-cluster", "team", "web", "", "Deployment", "other-api", "uid-other")
	if err != nil || wrongWorkload != nil {
		t.Fatalf("FindSBOMByHashOwner with other workload = %+v, err %v; want nil", wrongWorkload, err)
	}
	pending, err := c.FindPendingSBOMJob(ctx, hash, "source-cluster", "team", "web", "", "Deployment", "web-api", "uid-web")
	if err != nil || pending == nil || pending.JobID != pendingID {
		t.Fatalf("FindPendingSBOMJob = %+v, err %v; want job %s", pending, err, pendingID)
	}
	pendingOtherOrigin, err := c.FindPendingSBOMJob(ctx, hash, "source-cluster", "team", "web", "ci", "Deployment", "web-api", "uid-web")
	if err != nil || pendingOtherOrigin != nil {
		t.Fatalf("FindPendingSBOMJob with other origin = %+v, err %v; want nil", pendingOtherOrigin, err)
	}
	pendingOtherWorkload, err := c.FindPendingSBOMJob(ctx, hash, "source-cluster", "team", "web", "", "CronJob", "other", "uid-other")
	if err != nil || pendingOtherWorkload != nil {
		t.Fatalf("FindPendingSBOMJob with other workload = %+v, err %v; want nil", pendingOtherWorkload, err)
	}
	foundEarlier, err := c.FindEarlierActiveSBOMJob(ctx, hash, laterJob)
	if err != nil || foundEarlier == nil || foundEarlier.JobID != pendingID {
		t.Fatalf("FindEarlierActiveSBOMJob(later) = %+v, err %v; want %s", foundEarlier, err, pendingID)
	}
	foundBeforeFirst, err := c.FindEarlierActiveSBOMJob(ctx, hash, earlierJob)
	if err != nil || foundBeforeFirst != nil {
		t.Fatalf("FindEarlierActiveSBOMJob(earlier with done/failed/vex before it) = %+v, err %v; want nil", foundBeforeFirst, err)
	}
	foundSmallTie, err := c.FindEarlierActiveSBOMJob(ctx, tieHash, largeTieJob)
	if err != nil || foundSmallTie == nil || foundSmallTie.JobID != smallTieID {
		t.Fatalf("FindEarlierActiveSBOMJob(same-ms larger job_id) = %+v, err %v; want %s", foundSmallTie, err, smallTieID)
	}
	foundBeforeSmallTie, err := c.FindEarlierActiveSBOMJob(ctx, tieHash, smallTieJob)
	if err != nil || foundBeforeSmallTie != nil {
		t.Fatalf("FindEarlierActiveSBOMJob(same-ms smaller job_id) = %+v, err %v; want nil", foundBeforeSmallTie, err)
	}

	clonedID, err := c.CloneImageSBOM(ctx, *owner, hash, "", "", "", "", "target-cluster", "team", "worker", "", "ci", "", []string{"fleet"}, "Deployment", "worker-api", "uid-worker")
	if err != nil {
		t.Fatalf("CloneImageSBOM: %v", err)
	}
	if clonedID != targetID.String() {
		t.Fatalf("clone ID = %s, want deterministic %s", clonedID, targetID)
	}
	clonedOwner, err := c.FindSBOMByHashOwner(ctx, hash, "target-cluster", "team", "worker", "ci", "Deployment", "worker-api", "uid-worker")
	if err != nil || clonedOwner == nil || clonedOwner.SBOMID != targetID {
		t.Fatalf("cloned owner = %+v, err %v; want target %s", clonedOwner, err, targetID)
	}

	// CloneImageSBOM skips re-scanning so it copies both uploaded and feed VEX.
	clonedVEX, err := c.QuerySBOMVEXStatements(ctx, targetID.String())
	if err != nil {
		t.Fatalf("QuerySBOMVEXStatements cloned: %v", err)
	}
	if len(clonedVEX) != 2 {
		t.Fatalf("CloneImageSBOM VEX count = %d (%+v), want 2", len(clonedVEX), clonedVEX)
	}

	// Worker fallback clones only non-feed uploaded statements since the worker
	// generates fresh advisory-feed statements itself.
	if err := c.CloneUploadedScopedVEX(ctx, sourceID, workerVEXTargetID, "target-cluster", "team", "worker"); err != nil {
		t.Fatalf("CloneUploadedScopedVEX: %v", err)
	}
	workerVEX, err := c.QuerySBOMVEXStatements(ctx, workerVEXTargetID.String())
	if err != nil {
		t.Fatalf("QuerySBOMVEXStatements worker VEX: %v", err)
	}
	if len(workerVEX) != 1 || workerVEX[0].VulnID != "CVE-2024-0001" {
		t.Fatalf("worker cloned VEX statements = %+v, want only non-feed CVE-2024-0001", workerVEX)
	}

	// Clone must not inherit first owner's source_repo, source_ref, parent, or tags.
	var gotSourceRepo, gotSourceRef, gotParent string
	var gotTags []string
	if err := c.Conn.QueryRow(ctx, `
		SELECT source_repo, source_ref, parent, tags
		FROM sboms FINAL WHERE sbom_id = ?`, targetID).Scan(&gotSourceRepo, &gotSourceRef, &gotParent, &gotTags); err != nil {
		t.Fatalf("query cloned sbom attribution: %v", err)
	}
	if gotSourceRepo != "" || gotSourceRef != "" || gotParent != "" || len(gotTags) != 1 || gotTags[0] != "fleet" {
		t.Fatalf("cloned attribution leaked source fields: repo=%q ref=%q parent=%q tags=%v", gotSourceRepo, gotSourceRef, gotParent, gotTags)
	}

	// Clone must carry its own crypto_documents and crypto_assets under target ownership.
	cryptoDoc, err := c.QueryCryptoDocument(ctx, targetID.String(), 1, 10)
	if err != nil {
		t.Fatalf("QueryCryptoDocument cloned: %v", err)
	}
	if !cryptoDoc.Inspected || len(cryptoDoc.Data) != 1 || cryptoDoc.Data[0].Name != "RSA-2048" {
		t.Fatalf("cloned crypto document = %+v, want RSA-2048", cryptoDoc)
	}
	var cryptoCluster, cryptoProject string
	if err := c.Conn.QueryRow(ctx, "SELECT cluster, project FROM crypto_assets FINAL WHERE sbom_id = ?", targetID).Scan(&cryptoCluster, &cryptoProject); err != nil {
		t.Fatalf("query cloned crypto ownership: %v", err)
	}
	if cryptoCluster != "target-cluster" || cryptoProject != "worker" {
		t.Fatalf("cloned crypto ownership = %q/%q, want target-cluster/worker", cryptoCluster, cryptoProject)
	}

	// Product-ref VEX resolution must return only copies sharing the resolved
	// SBOM's content hash, leaving older versions of the same repo/name untouched.
	for _, ref := range []string{"host-test", "https://github.com/example/source-only"} {
		targets, err := c.ResolveSBOMsByProductRef(ctx, ref)
		if err != nil {
			t.Fatalf("ResolveSBOMsByProductRef(%q): %v", ref, err)
		}
		seenTargets := map[string]SBOMScopeTarget{}
		for _, tgt := range targets {
			seenTargets[tgt.SBOMID] = tgt
		}
		if len(seenTargets) != 2 {
			t.Fatalf("ResolveSBOMsByProductRef(%q) returned %d targets (%+v), want 2", ref, len(seenTargets), targets)
		}
		if _, leakedOlder := seenTargets[otherVersionID.String()]; leakedOlder {
			t.Fatalf("ResolveSBOMsByProductRef(%q) leaked older version %s", ref, otherVersionID)
		}
		if seenTargets[sourceID.String()].Project != "web" || seenTargets[targetID.String()].Project != "worker" {
			t.Fatalf("unexpected resolved ownership targets for %q: %+v", ref, seenTargets)
		}
	}

	// ApplyVEXReachabilityBatch must update every scoped copy in one mutation while leaving older versions untouched.
	if err := c.ApplyVEXReachabilityBatch(ctx, []string{sourceID.String(), targetID.String()}, "CVE-2024-0001", "pkg:generic/root@1", models.ReachabilityNotReachable, "OpenVEX", "https://example.com/vex/uploaded", now); err != nil {
		t.Fatalf("ApplyVEXReachabilityBatch: %v", err)
	}
	for _, tc := range []struct {
		id   uuid.UUID
		want string
	}{
		{sourceID, models.ReachabilityNotReachable},
		{targetID, models.ReachabilityNotReachable},
		{otherVersionID, models.ReachabilityUnknown},
	} {
		var got string
		if err := c.Conn.QueryRow(ctx, "SELECT reachability FROM vulnerabilities FINAL WHERE sbom_id = ? AND vuln_id = 'CVE-2024-0001'", tc.id).Scan(&got); err != nil {
			t.Fatalf("query reachability for %s: %v", tc.id, err)
		}
		if got != tc.want {
			t.Fatalf("sbom %s reachability = %q, want %q", tc.id, got, tc.want)
		}
	}
}

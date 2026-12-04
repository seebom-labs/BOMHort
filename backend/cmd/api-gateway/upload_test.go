package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/apikey"
	"github.com/seebom-labs/bomhort/backend/internal/claimlock"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/ociregistry"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// fakeUploadStore mirrors fakePinger (health_test.go) so uploadHandler can be
// exercised without a live ClickHouse connection.
type fakeUploadStore struct {
	mu                     sync.Mutex
	enqueueMarksPending    bool
	findPendingHook        func()
	hashExists             bool
	hashExistsErr          error
	vexTargetHashExists    bool
	enqueueErr             error
	enqueuedJobs           []models.IngestionJob
	imageOwner             *clickhouse.ImageSBOMRef
	sbomOwner              *clickhouse.ImageSBOMRef
	pendingJob             *models.IngestionJob
	targetSBOMs            map[string]*clickhouse.ImageSBOMRef
	clonedBy               string
	clonedContentKey       string
	clonedCluster          string
	clonedNamespace        string
	clonedProject          string
	clonedParent           string
	clonedSourceRepo       string
	clonedSourceRef        string
	clonedTags             []string
	clonedOrigin           string
	lastClonedWorkloadKind string
	lastClonedWorkloadName string
	lastClonedWorkloadUID  string
}

func (f *fakeUploadStore) FindSBOMByID(ctx context.Context, sbomID string) (*clickhouse.ImageSBOMRef, error) {
	if f.targetSBOMs != nil {
		return f.targetSBOMs[sbomID], nil
	}
	return f.imageOwner, nil
}

func (f *fakeUploadStore) FindImageByDigest(ctx context.Context, digest string) (*clickhouse.ImageSBOMRef, error) {
	return f.imageOwner, nil
}

func (f *fakeUploadStore) FindImageByDigestOwner(ctx context.Context, digest, imageRef, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*clickhouse.ImageSBOMRef, error) {
	if f.imageOwner != nil &&
		f.imageOwner.ImageRef == imageRef &&
		f.imageOwner.Cluster == cluster &&
		f.imageOwner.Namespace == namespace &&
		f.imageOwner.Project == project &&
		f.imageOwner.Origin == origin &&
		f.imageOwner.WorkloadKind == workloadKind &&
		f.imageOwner.WorkloadName == workloadName &&
		f.imageOwner.WorkloadUID == workloadUID {
		return f.imageOwner, nil
	}
	return nil, nil
}

func (f *fakeUploadStore) FindSBOMByHash(ctx context.Context, hash string) (*clickhouse.ImageSBOMRef, error) {
	if f.sbomOwner != nil {
		return f.sbomOwner, nil
	}
	return f.imageOwner, nil
}

func (f *fakeUploadStore) FindSBOMByHashOwner(ctx context.Context, hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*clickhouse.ImageSBOMRef, error) {
	if f.hashExistsErr != nil {
		return nil, f.hashExistsErr
	}
	for _, ref := range []*clickhouse.ImageSBOMRef{f.sbomOwner, f.imageOwner} {
		if ref != nil && ref.Cluster == cluster && ref.Namespace == namespace && ref.Project == project && ref.Origin == origin &&
			ref.WorkloadKind == workloadKind && ref.WorkloadName == workloadName && ref.WorkloadUID == workloadUID {
			return ref, nil
		}
	}
	return nil, nil
}

func (f *fakeUploadStore) FindPendingSBOMJob(ctx context.Context, hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*models.IngestionJob, error) {
	if f.findPendingHook != nil {
		f.findPendingHook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j := f.pendingJob
	if j != nil && j.Cluster == cluster && j.Namespace == namespace && j.Project == project && j.Origin == origin &&
		j.WorkloadKind == workloadKind && j.WorkloadName == workloadName && j.WorkloadUID == workloadUID {
		return j, nil
	}
	return nil, nil
}

func (f *fakeUploadStore) FindPendingImageJob(ctx context.Context, digest, imageRef, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*models.IngestionJob, error) {
	if f.pendingJob != nil && f.pendingJob.Origin == origin && f.pendingJob.Cluster == cluster && f.pendingJob.Namespace == namespace && f.pendingJob.Project == project &&
		f.pendingJob.WorkloadKind == workloadKind && f.pendingJob.WorkloadName == workloadName && f.pendingJob.WorkloadUID == workloadUID {
		return f.pendingJob, nil
	}
	return nil, nil
}

func (f *fakeUploadStore) CloneImageSBOM(ctx context.Context, source clickhouse.ImageSBOMRef, contentKey, digest, imageRef, sourceRepo, sourceRef, cluster, namespace, project, parent, origin, uploadedBy string, tags []string, workloadKind, workloadName, workloadUID string) (string, error) {
	f.clonedBy = uploadedBy
	f.clonedContentKey = contentKey
	f.clonedCluster = cluster
	f.clonedNamespace = namespace
	f.clonedProject = project
	f.clonedParent = parent
	f.clonedSourceRepo = sourceRepo
	f.clonedSourceRef = sourceRef
	f.clonedTags = append([]string(nil), tags...)
	f.clonedOrigin = origin
	f.lastClonedWorkloadKind = workloadKind
	f.lastClonedWorkloadName = workloadName
	f.lastClonedWorkloadUID = workloadUID
	return "cloned-sbom-id", nil
}

func (f *fakeUploadStore) HashExists(ctx context.Context, hash string) (bool, error) {
	return f.hashExists, f.hashExistsErr
}

func (f *fakeUploadStore) VEXTargetHashExists(ctx context.Context, hash, sbomID string) (bool, error) {
	return f.vexTargetHashExists, f.hashExistsErr
}

func (f *fakeUploadStore) EnqueueJobs(ctx context.Context, jobs []models.IngestionJob) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.enqueueErr != nil {
		return f.enqueueErr
	}
	f.enqueuedJobs = append(f.enqueuedJobs, jobs...)
	if f.enqueueMarksPending && f.pendingJob == nil && len(jobs) > 0 {
		j := jobs[0]
		f.pendingJob = &j
	}
	return nil
}

// fakeS3Store implements uploadObjectStore for testing the S3 push-upload
// routing path (#135) without a live S3-compatible endpoint.
type fakeS3Store struct {
	putErr      error
	removeErr   error
	puts        []fakePut
	removedKeys []string
}

type fakePut struct {
	bucket string
	key    string
	size   int64
	body   []byte
}

func (f *fakeS3Store) PutObject(ctx context.Context, bucket, key string, body io.Reader, size int64) error {
	if f.putErr != nil {
		return f.putErr
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	f.puts = append(f.puts, fakePut{bucket: bucket, key: key, size: size, body: data})
	return nil
}

func (f *fakeS3Store) RemoveObject(ctx context.Context, bucket, key string) error {
	if f.removeErr != nil {
		return f.removeErr
	}
	f.removedKeys = append(f.removedKeys, bucket+"/"+key)
	return nil
}

// testUploadConfig defaults AuthEnabled to true since uploadHandler refuses
// to serve at all when it's false (see TestUploadHandler_AuthDisabled_Returns403).
// Tests that specifically need the disabled case override it explicitly.
func testUploadConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		SBOMDir:         t.TempDir(),
		MaxUploadSizeMB: 1,
		ClusterName:     "default-cluster",
		AuthEnabled:     true,
	}
}

// localUploadHandler builds an uploadHandler configured for the local-
// filesystem fallback path (no S3 skipScan bucket configured) — the mode
// most tests in this file exercise.
func localUploadHandler(cfg *config.Config, store uploadStore) http.HandlerFunc {
	return uploadHandler(uploadDeps{
		cfg:            cfg,
		store:          store,
		imageDedupLock: claimlock.LocalKeyed(),
		localWritable:  true,
	})
}

// assertNoFilesInPushedDir fails the test if SBOM_DIR/pushed contains any
// file — used to prove temp files are cleaned up on every non-persisting path
// (duplicate hash, enqueue failure, invalid content, S3 routing).
func assertNoFilesInPushedDir(t *testing.T, cfg *config.Config) {
	t.Helper()
	pushedDir := filepath.Join(cfg.SBOMDir, "pushed")
	entries, err := os.ReadDir(pushedDir)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		t.Fatalf("failed to read pushed dir: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Errorf("expected no files left in pushed dir, found: %v", names)
	}
}

func TestUploadHandler_HappyPath(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{}
	h := localUploadHandler(cfg, store)

	body := []byte(`{"spdxVersion": "SPDX-2.3"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader(body))
	req.Header.Set("X-Filename", "project.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "pending" {
		t.Errorf("expected status=pending, got %q", resp["status"])
	}
	if resp["job_type"] != "sbom" {
		t.Errorf("expected job_type=sbom, got %q", resp["job_type"])
	}
	if resp["job_id"] == "" {
		t.Error("expected non-empty job_id")
	}

	if len(store.enqueuedJobs) != 1 {
		t.Fatalf("expected 1 enqueued job, got %d", len(store.enqueuedJobs))
	}
	job := store.enqueuedJobs[0]
	if job.JobType != "sbom" {
		t.Errorf("enqueued job type = %q, want sbom", job.JobType)
	}
	if job.Status != models.JobStatusPending {
		t.Errorf("enqueued job status = %q, want pending", job.Status)
	}
	if job.Cluster != "default-cluster" {
		t.Errorf("enqueued job cluster = %q, want default-cluster", job.Cluster)
	}
	if !strings.HasPrefix(job.SourceFile, "pushed"+string(filepath.Separator)) {
		t.Errorf("enqueued job source file = %q, want prefix pushed/", job.SourceFile)
	}

	// The file must actually be written under SBOM_DIR/pushed/.
	absPath := filepath.Join(cfg.SBOMDir, job.SourceFile)
	written, err := os.ReadFile(absPath)
	if err != nil {
		t.Fatalf("expected uploaded file on disk at %s: %v", absPath, err)
	}
	if !bytes.Equal(written, body) {
		t.Errorf("written file contents = %q, want %q", written, body)
	}
}

func TestUploadHandler_ImageIdentity(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{}
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?image=ghcr.io%2Facme%2Fapi%40"+strings.ReplaceAll(digest, ":", "%3A"), strings.NewReader(`{}`))
	req.Header.Set("X-Filename", "api.spdx.json")
	rec := httptest.NewRecorder()
	localUploadHandler(cfg, store).ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := store.enqueuedJobs[0]; got.ImageRef != "ghcr.io/acme/api" || got.ImageDigest != digest {
		t.Errorf("queued image identity = (%q, %q)", got.ImageRef, got.ImageDigest)
	}
}

func TestUploadHandler_ImageDigestDedup(t *testing.T) {
	cfg := testUploadConfig(t)
	cfg.DedupByImageDigest = true
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		name       string
		owner      clickhouse.ImageSBOMRef
		wantResult string
	}{
		{name: "same image and ownership", owner: clickhouse.ImageSBOMRef{ImageRef: "ghcr.io/acme/api", Cluster: "default-cluster"}, wantResult: "duplicate"},
		{name: "new ownership", owner: clickhouse.ImageSBOMRef{ImageRef: "ghcr.io/acme/api", Cluster: "other-cluster"}, wantResult: "reused"},
		{name: "new reference, same digest and ownership", owner: clickhouse.ImageSBOMRef{ImageRef: "ghcr.io/acme/api:stable", Cluster: "default-cluster"}, wantResult: "reused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeUploadStore{imageOwner: &tc.owner}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?image=ghcr.io%2Facme%2Fapi%40"+strings.ReplaceAll(digest, ":", "%3A"), strings.NewReader(`{}`))
			req.Header.Set("X-Filename", "api.spdx.json")
			rec := httptest.NewRecorder()
			localUploadHandler(cfg, store).ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body["status"] != tc.wantResult {
				t.Errorf("status result = %q, want %q", body["status"], tc.wantResult)
			}
			if got, want := body["duplicate"], tc.wantResult == "duplicate"; got != want {
				t.Errorf("duplicate = %v, want %v", got, want)
			}
			if len(store.enqueuedJobs) != 0 {
				t.Errorf("dedup path enqueued %d jobs", len(store.enqueuedJobs))
			}
			assertNoFilesInPushedDir(t, cfg)
		})
	}
}

func TestUploadHandler_ImageDigestReuseKeepsUploadedBy(t *testing.T) {
	cfg := testUploadConfig(t)
	cfg.DedupByImageDigest = true
	store := &fakeUploadStore{imageOwner: &clickhouse.ImageSBOMRef{ImageRef: "ghcr.io/acme/api", Cluster: "other-cluster"}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?image=ghcr.io%2Facme%2Fapi%40sha256%3A"+strings.Repeat("a", 64), strings.NewReader(`{}`))
	req.Header.Set("X-Filename", "api.spdx.json")
	req = req.WithContext(apikey.WithKey(req.Context(), &apikey.Key{Name: "ci-key"}))
	rec := httptest.NewRecorder()
	localUploadHandler(cfg, store).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"reused"`) {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if store.clonedBy != "ci-key" {
		t.Errorf("cloned uploaded_by = %q, want ci-key", store.clonedBy)
	}
}

func TestUploadHandler_ImageDigestPendingJob(t *testing.T) {
	cfg := testUploadConfig(t)
	cfg.DedupByImageDigest = true
	jobID := uuid.New()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	store := &fakeUploadStore{pendingJob: &models.IngestionJob{
		JobID: jobID, Cluster: cfg.ClusterName, ImageRef: "ghcr.io/acme/api", ImageDigest: digest,
	}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?image=ghcr.io%2Facme%2Fapi%40"+strings.ReplaceAll(digest, ":", "%3A"), strings.NewReader(`{}`))
	req.Header.Set("X-Filename", "api.spdx.json")
	rec := httptest.NewRecorder()
	localUploadHandler(cfg, store).ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["job_id"] != jobID.String() || len(store.enqueuedJobs) != 0 {
		t.Fatalf("pending response = %#v; enqueued jobs = %d", body, len(store.enqueuedJobs))
	}
}

func TestUploadHandler_ImageDigestDedup_TwoWorkloadsSharingImage(t *testing.T) {
	cfg := testUploadConfig(t)
	cfg.DedupByImageDigest = true
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// Workload 1 has already ingested the image.
	store := &fakeUploadStore{
		imageOwner: &clickhouse.ImageSBOMRef{
			ImageRef:     "ghcr.io/acme/api",
			Cluster:      "default-cluster",
			Namespace:    "default",
			Project:      "my-project",
			Origin:       "cluster-scan",
			WorkloadKind: "Deployment",
			WorkloadName: "payment-service",
			WorkloadUID:  "11111111-1111-1111-1111-111111111111",
		},
	}

	// 1. Upload for Workload 1 with identical ownership and workload identity -> duplicate
	req1 := httptest.NewRequest(http.MethodPost,
		"/api/v1/sboms/upload?image=ghcr.io%2Facme%2Fapi%40"+strings.ReplaceAll(digest, ":", "%3A")+
			"&cluster=default-cluster&namespace=default&project=my-project&origin=cluster-scan&workload_kind=Deployment&workload_name=payment-service&workload_uid=11111111-1111-1111-1111-111111111111",
		strings.NewReader(`{}`))
	req1.Header.Set("X-Filename", "api.spdx.json")
	rec1 := httptest.NewRecorder()
	localUploadHandler(cfg, store).ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("workload 1 status = %d: %s", rec1.Code, rec1.Body.String())
	}
	var body1 map[string]any
	if err := json.Unmarshal(rec1.Body.Bytes(), &body1); err != nil {
		t.Fatal(err)
	}
	if body1["status"] != "duplicate" || body1["duplicate"] != true {
		t.Errorf("workload 1 result = %#v, want duplicate: true", body1)
	}

	// 2. Upload for Workload 2 sharing the same image and ownership tuple (cluster/namespace/project/origin) -> reused
	req2 := httptest.NewRequest(http.MethodPost,
		"/api/v1/sboms/upload?image=ghcr.io%2Facme%2Fapi%40"+strings.ReplaceAll(digest, ":", "%3A")+
			"&cluster=default-cluster&namespace=default&project=my-project&origin=cluster-scan&workload_kind=Deployment&workload_name=checkout-service&workload_uid=22222222-2222-2222-2222-222222222222",
		strings.NewReader(`{}`))
	req2.Header.Set("X-Filename", "api.spdx.json")
	rec2 := httptest.NewRecorder()
	localUploadHandler(cfg, store).ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("workload 2 status = %d: %s", rec2.Code, rec2.Body.String())
	}
	var body2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &body2); err != nil {
		t.Fatal(err)
	}
	if body2["status"] != "reused" || body2["duplicate"] != false || body2["reused"] != true {
		t.Errorf("workload 2 result = %#v, want reused: true", body2)
	}
	// Verify that CloneImageSBOM received Workload 2's identity
	if store.lastClonedWorkloadKind != "Deployment" || store.lastClonedWorkloadName != "checkout-service" || store.lastClonedWorkloadUID != "22222222-2222-2222-2222-222222222222" {
		t.Errorf("cloned workload identity = (%q, %q, %q), want Deployment/checkout-service/22222222-2222-2222-2222-222222222222",
			store.lastClonedWorkloadKind, store.lastClonedWorkloadName, store.lastClonedWorkloadUID)
	}

	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_ImageDigestPendingJob_WorkloadIdentity(t *testing.T) {
	cfg := testUploadConfig(t)
	cfg.DedupByImageDigest = true
	jobID := uuid.New()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	store := &fakeUploadStore{
		pendingJob: &models.IngestionJob{
			JobID:        jobID,
			Cluster:      cfg.ClusterName,
			Project:      "payment-service",
			ImageRef:     "ghcr.io/acme/api",
			ImageDigest:  digest,
			WorkloadKind: "Deployment",
			WorkloadName: "payment-service",
			WorkloadUID:  "11111111-1111-1111-1111-111111111111",
		},
		imageOwner: &clickhouse.ImageSBOMRef{
			ImageRef: "ghcr.io/acme/api",
		},
	}

	// Request for workload 1 matches the pending job
	req1 := httptest.NewRequest(http.MethodPost,
		"/api/v1/sboms/upload?image=ghcr.io%2Facme%2Fapi%40"+strings.ReplaceAll(digest, ":", "%3A")+
			"&workload_kind=Deployment&workload_name=payment-service&workload_uid=11111111-1111-1111-1111-111111111111",
		strings.NewReader(`{}`))
	req1.Header.Set("X-Filename", "api.spdx.json")
	rec1 := httptest.NewRecorder()
	localUploadHandler(cfg, store).ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusAccepted {
		t.Fatalf("status = %d: %s", rec1.Code, rec1.Body.String())
	}
	var body1 map[string]string
	if err := json.Unmarshal(rec1.Body.Bytes(), &body1); err != nil {
		t.Fatal(err)
	}
	if body1["job_id"] != jobID.String() {
		t.Fatalf("pending response = %#v, want job_id %s", body1, jobID)
	}

	// Request for workload 2 sharing the image does NOT match workload 1's pending job;
	// since the image exists in store, it clones/reuses rather than waiting on workload 1's job.
	req2 := httptest.NewRequest(http.MethodPost,
		"/api/v1/sboms/upload?image=ghcr.io%2Facme%2Fapi%40"+strings.ReplaceAll(digest, ":", "%3A")+
			"&workload_kind=Deployment&workload_name=checkout-service&workload_uid=22222222-2222-2222-2222-222222222222",
		strings.NewReader(`{}`))
	req2.Header.Set("X-Filename", "api.spdx.json")
	rec2 := httptest.NewRecorder()
	localUploadHandler(cfg, store).ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec2.Code, rec2.Body.String())
	}
	var body2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &body2); err != nil {
		t.Fatal(err)
	}
	if body2["status"] != "reused" {
		t.Fatalf("workload 2 status = %#v, want reused", body2)
	}
	if store.lastClonedWorkloadName != "checkout-service" {
		t.Errorf("cloned workload name = %q, want checkout-service", store.lastClonedWorkloadName)
	}
}

func TestUploadHandler_OriginOverride(t *testing.T) {
	cfg := testUploadConfig(t)
	cfg.Origin = "registry"
	store := &fakeUploadStore{}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?origin=CI", strings.NewReader(`{}`))
	req.Header.Set("X-Filename", "api.spdx.json")
	rec := httptest.NewRecorder()
	localUploadHandler(cfg, store).ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.enqueuedJobs) != 1 || store.enqueuedJobs[0].Origin != "ci" {
		t.Fatalf("queued origin = %#v, want ci", store.enqueuedJobs)
	}

	for _, query := range []string{"origin=unknown", "origin=ci&origin=registry"} {
		req = httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?"+query, strings.NewReader(`{}`))
		req.Header.Set("X-Filename", "api.spdx.json")
		rec = httptest.NewRecorder()
		localUploadHandler(cfg, store).ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s status = %d, want 400", query, rec.Code)
		}
	}
}

func TestUploadHandler_AuthDisabled_Returns403(t *testing.T) {
	cfg := testUploadConfig(t)
	cfg.AuthEnabled = false
	store := &fakeUploadStore{}
	h := localUploadHandler(cfg, store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(`{"spdxVersion": "SPDX-2.3"}`)))
	req.Header.Set("X-Filename", "project.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when AUTH_ENABLED=false, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.enqueuedJobs) != 0 {
		t.Errorf("upload must not proceed to enqueue when auth is disabled")
	}
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_NoStorageConfigured_Returns503(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{}
	// useS3Push=false, localWritable=false: neither storage backend usable.
	h := uploadHandler(uploadDeps{cfg: cfg, store: store})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(`{"spdxVersion":"SPDX-2.3"}`)))
	req.Header.Set("X-Filename", "project.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when no upload storage is configured, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.enqueuedJobs) != 0 {
		t.Errorf("must not enqueue a job when no storage is available")
	}
}

// The gateway/worker handoff for push uploads (#590). A local upload is only
// worth queuing when the worker can open it, and the worker resolves a job's
// source file with cfg.LocalSBOMPath. Without a shared SBOM_DIR
// (SBOM_DIR_DISABLED, the chart's sbomSource.enabled=false) the directory is
// still writable inside the gateway's own container, which used to be enough
// to answer 202 and queue a file no worker could read.
func TestUploadStorage_GatewayWorkerHandoff(t *testing.T) {
	body := []byte(`{"spdxVersion": "SPDX-2.3"}`)
	upload := func(t *testing.T, cfg *config.Config, s3Store uploadObjectStore) (*httptest.ResponseRecorder, *fakeUploadStore) {
		t.Helper()
		store := &fakeUploadStore{}
		pushBucket, useS3Push, localWritable := resolveUploadStorage(cfg, s3Store != nil)
		h := uploadHandler(uploadDeps{
			cfg:            cfg,
			store:          store,
			imageDedupLock: claimlock.LocalKeyed(),
			s3Store:        s3Store,
			pushBucket:     pushBucket,
			useS3Push:      useS3Push,
			localWritable:  localWritable,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader(body))
		req.Header.Set("X-Filename", "project.spdx.json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec, store
	}
	scanBucket := config.S3BucketConfig{Name: "sboms"}

	t.Run("shared directory: the worker can open what the gateway queued", func(t *testing.T) {
		cfg := testUploadConfig(t)
		rec, store := upload(t, cfg, nil)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
		}
		if len(store.enqueuedJobs) != 1 {
			t.Fatalf("expected 1 enqueued job, got %d", len(store.enqueuedJobs))
		}
		path, err := cfg.LocalSBOMPath(store.enqueuedJobs[0].SourceFile)
		if err != nil {
			t.Fatalf("worker cannot resolve the queued source file: %v", err)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, body) {
			t.Errorf("worker read %q, %v; want the uploaded body", got, err)
		}
	})

	t.Run("no shared directory: a writable SBOM_DIR is not upload storage", func(t *testing.T) {
		cfg := testUploadConfig(t) // SBOMDir is a writable temp dir
		cfg.SBOMDirDisabled = true
		cfg.S3Buckets = []config.S3BucketConfig{scanBucket}

		rec, store := upload(t, cfg, &fakeS3Store{})
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "no shared SBOM_DIR") {
			t.Errorf("503 should say the local fallback is unavailable, got: %s", rec.Body.String())
		}
		if len(store.enqueuedJobs) != 0 {
			t.Errorf("queued %d job(s) for a file no worker can read", len(store.enqueuedJobs))
		}
		if _, err := os.Stat(filepath.Join(cfg.SBOMDir, "pushed")); !os.IsNotExist(err) {
			t.Errorf("the gateway must not touch SBOM_DIR/pushed without a shared directory (stat: %v)", err)
		}
		if _, err := cfg.LocalSBOMPath(filepath.Join("pushed", "project.spdx.json")); err == nil {
			t.Error("the worker must refuse a local source file without a shared directory")
		}
	})

	t.Run("no shared directory: uploads still reach a skipScan bucket", func(t *testing.T) {
		cfg := testUploadConfig(t)
		cfg.SBOMDirDisabled = true
		cfg.S3Buckets = []config.S3BucketConfig{scanBucket, {Name: "pushed", SkipScan: true}}
		s3Store := &fakeS3Store{}

		rec, store := upload(t, cfg, s3Store)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
		}
		if len(store.enqueuedJobs) != 1 || !strings.HasPrefix(store.enqueuedJobs[0].SourceFile, "s3://pushed/") {
			t.Errorf("expected one job with an s3://pushed/ source, got %+v", store.enqueuedJobs)
		}
		assertNoFilesInPushedDir(t, cfg)
	})
}

func TestUploadHandler_MissingFilenameHeader(t *testing.T) {
	cfg := testUploadConfig(t)
	h := localUploadHandler(cfg, &fakeUploadStore{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(`{}`)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for missing X-Filename, got %d", rec.Code)
	}
}

func TestUploadHandler_UnsupportedExtension(t *testing.T) {
	cfg := testUploadConfig(t)
	h := localUploadHandler(cfg, &fakeUploadStore{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(`hello`)))
	req.Header.Set("X-Filename", "notes.txt")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for unsupported extension, got %d", rec.Code)
	}
}

func TestUploadHandler_DuplicateContentHash(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{
		sbomOwner: &clickhouse.ImageSBOMRef{
			Cluster:   cfg.ClusterName,
			Namespace: cfg.Namespace,
			Project:   cfg.Project,
		},
	}
	h := localUploadHandler(cfg, store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
	req.Header.Set("X-Filename", "app.cdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for duplicate content, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "duplicate" {
		t.Errorf("expected status=duplicate, got %q", resp["status"])
	}
	if len(store.enqueuedJobs) != 0 {
		t.Errorf("duplicate content must not enqueue a job, got %d", len(store.enqueuedJobs))
	}

	// The staged temp file must be cleaned up — a duplicate must not leave
	// anything behind in SBOM_DIR/pushed/.
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_KnownContentDifferentProject_Reused(t *testing.T) {
	cfg := testUploadConfig(t)
	existingID := uuid.New()
	store := &fakeUploadStore{
		sbomOwner: &clickhouse.ImageSBOMRef{
			SBOMID:    existingID,
			Cluster:   "default-cluster",
			Namespace: "shop",
			Project:   "web",
		},
	}
	h := localUploadHandler(cfg, store)

	// Upload identical content for a different project ("worker")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?namespace=shop&project=worker", bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
	req.Header.Set("X-Filename", "app.cdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for reused content on new project, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "reused" {
		t.Errorf("expected status=reused, got %v", resp["status"])
	}
	if resp["reused"] != true {
		t.Errorf("expected reused=true, got %v", resp["reused"])
	}
	if resp["duplicate"] != false {
		t.Errorf("expected duplicate=false, got %v", resp["duplicate"])
	}
	if resp["sbom_id"] != "cloned-sbom-id" {
		t.Errorf("expected sbom_id=cloned-sbom-id, got %v", resp["sbom_id"])
	}
	if store.clonedCluster != "default-cluster" || store.clonedNamespace != "shop" || store.clonedProject != "worker" {
		t.Errorf("cloned target = %q/%q/%q, want default-cluster/shop/worker", store.clonedCluster, store.clonedNamespace, store.clonedProject)
	}
	if len(store.enqueuedJobs) != 0 {
		t.Errorf("reused content must not enqueue a job, got %d", len(store.enqueuedJobs))
	}
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_KnownContentDifferentWorkload_Reused(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{
		sbomOwner: &clickhouse.ImageSBOMRef{
			SBOMID:       uuid.New(),
			Cluster:      cfg.ClusterName,
			Namespace:    "shop",
			Project:      "api",
			WorkloadKind: "Deployment",
			WorkloadName: "api-blue",
			WorkloadUID:  "11111111-1111-1111-1111-111111111111",
		},
	}
	h := localUploadHandler(cfg, store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?namespace=shop&project=api&workload_kind=Deployment&workload_name=api-green&workload_uid=22222222-2222-2222-2222-222222222222", bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
	req.Header.Set("X-Filename", "app.cdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for reused content on different workload, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "reused" || resp["reused"] != true {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if store.lastClonedWorkloadKind != "Deployment" || store.lastClonedWorkloadName != "api-green" || store.lastClonedWorkloadUID != "22222222-2222-2222-2222-222222222222" {
		t.Errorf("cloned workload = %q/%q/%q, want Deployment/api-green/22222222-...", store.lastClonedWorkloadKind, store.lastClonedWorkloadName, store.lastClonedWorkloadUID)
	}
	if len(store.enqueuedJobs) != 0 {
		t.Errorf("reused content must not enqueue a job, got %d", len(store.enqueuedJobs))
	}
}

func TestUploadHandler_DuplicateVEX_Returns200(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{hashExists: true}
	h := localUploadHandler(cfg, store)

	vexDoc := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex/1","statements":[{"vulnerability":{"name":"CVE-2024-0001"},"products":[{"@id":"https://example.com/app"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", strings.NewReader(vexDoc))
	req.Header.Set("X-Filename", "app.openvex.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for duplicate VEX upload, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "duplicate" || resp["sha256_hash"] == "" {
		t.Errorf("unexpected response: %+v", resp)
	}
	if len(store.enqueuedJobs) != 0 {
		t.Errorf("duplicate VEX must not enqueue a job, got %d", len(store.enqueuedJobs))
	}
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_VEXDuplicateIsScopedToExplicitTarget(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		name := "new target"
		if duplicate {
			name = "same target"
		}
		t.Run(name, func(t *testing.T) {
			cfg := testUploadConfig(t)
			store := &fakeUploadStore{hashExists: true, vexTargetHashExists: duplicate}
			target := uuid.New().String()
			doc := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex/1","statements":[{"vulnerability":{"name":"CVE-2024-0001"},"products":[{"@id":"https://example.com/app"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`
			req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?sbom_id="+target, strings.NewReader(doc))
			req.Header.Set("X-Filename", "app.openvex.json")
			rec := httptest.NewRecorder()
			localUploadHandler(cfg, store).ServeHTTP(rec, req)
			if duplicate {
				if rec.Code != http.StatusOK || len(store.enqueuedJobs) != 0 {
					t.Fatalf("same-target duplicate = %d %s, jobs=%d", rec.Code, rec.Body.String(), len(store.enqueuedJobs))
				}
			} else if rec.Code != http.StatusAccepted || len(store.enqueuedJobs) != 1 || store.enqueuedJobs[0].TargetSBOMID != target {
				t.Fatalf("new-target upload = %d %s, jobs=%+v", rec.Code, rec.Body.String(), store.enqueuedJobs)
			}
		})
	}
}

func TestUploadHandler_ContentReuseDoesNotUseImageKey(t *testing.T) {
	cfg := testUploadConfig(t)
	digest := "sha256:" + strings.Repeat("a", 64)
	store := &fakeUploadStore{sbomOwner: &clickhouse.ImageSBOMRef{SBOMID: uuid.New(), Project: "other", ImageDigest: digest}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?image=example.com/app@"+digest, strings.NewReader(`{}`))
	req.Header.Set("X-Filename", "app.spdx.json")
	rec := httptest.NewRecorder()
	localUploadHandler(cfg, store).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(store.clonedContentKey) != 64 || store.clonedContentKey == digest {
		t.Fatalf("content clone = %d %s, key=%q", rec.Code, rec.Body.String(), store.clonedContentKey)
	}
}

func TestUploadHandler_KnownContentDifferentCluster_Reused(t *testing.T) {
	cfg := testUploadConfig(t)
	existingID := uuid.New()
	store := &fakeUploadStore{
		sbomOwner: &clickhouse.ImageSBOMRef{
			SBOMID:    existingID,
			Cluster:   "prod-a",
			Namespace: "default",
			Project:   "api",
		},
	}
	h := localUploadHandler(cfg, store)

	// Upload identical content for cluster "prod-b"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?cluster=prod-b&namespace=default&project=api", bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
	req.Header.Set("X-Filename", "app.cdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for reused content on new cluster, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "reused" || resp["reused"] != true {
		t.Errorf("unexpected response: %+v", resp)
	}
	if len(store.enqueuedJobs) != 0 {
		t.Errorf("reused content must not enqueue a job, got %d", len(store.enqueuedJobs))
	}
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_KnownContentPendingJob_SameOwnership(t *testing.T) {
	cfg := testUploadConfig(t)
	jobID := uuid.New()
	store := &fakeUploadStore{
		pendingJob: &models.IngestionJob{
			JobID:     jobID,
			Cluster:   cfg.ClusterName,
			Namespace: "shop",
			Project:   "web",
		},
	}
	h := localUploadHandler(cfg, store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?namespace=shop&project=web", bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
	req.Header.Set("X-Filename", "app.cdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for pending upload, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "pending" || resp["job_id"] != jobID.String() {
		t.Errorf("unexpected response: %+v", resp)
	}
	if len(store.enqueuedJobs) != 0 {
		t.Errorf("pending content must not enqueue another job, got %d", len(store.enqueuedJobs))
	}
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_ConcurrentIdenticalUploads_EnqueueOnce(t *testing.T) {
	cfg := testUploadConfig(t)
	entered := make(chan struct{}, 1)
	var hookOnce sync.Once
	store := &fakeUploadStore{
		enqueueMarksPending: true,
		findPendingHook: func() {
			hookOnce.Do(func() {
				entered <- struct{}{}
				time.Sleep(25 * time.Millisecond)
			})
		},
	}
	// Exercise the default path without a cluster Lease lock to verify
	// localHashLock serialises identical uploads within a process.
	h := uploadHandler(uploadDeps{cfg: cfg, store: store, localWritable: true})
	var wg sync.WaitGroup
	codes := make(chan int, 6)
	launch := func() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?project=web", bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
			req.Header.Set("X-Filename", "app.cdx.json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			codes <- rec.Code
		}()
	}

	launch()
	<-entered
	for i := 0; i < 5; i++ {
		launch()
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusAccepted {
			t.Errorf("unexpected status %d", c)
		}
	}
	if n := len(store.enqueuedJobs); n != 1 {
		t.Fatalf("concurrent identical uploads enqueued %d jobs, want 1", n)
	}
}

func TestUploadHandler_DuplicateContentHash_MatchingWorkload(t *testing.T) {
	cfg := testUploadConfig(t)
	existingID := uuid.New()
	store := &fakeUploadStore{
		sbomOwner: &clickhouse.ImageSBOMRef{
			SBOMID:       existingID,
			Cluster:      cfg.ClusterName,
			Namespace:    "shop",
			Project:      "api",
			Origin:       "cluster-scan",
			WorkloadKind: "Deployment",
			WorkloadName: "api-blue",
			WorkloadUID:  "11111111-1111-1111-1111-111111111111",
		},
	}
	h := localUploadHandler(cfg, store)

	req := httptest.NewRequest(http.MethodPost,
		"/api/v1/sboms/upload?namespace=shop&project=api&origin=cluster-scan&workload_kind=Deployment&workload_name=api-blue&workload_uid=11111111-1111-1111-1111-111111111111",
		bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
	req.Header.Set("X-Filename", "app.cdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var resp map[string]any
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &resp) != nil {
		t.Fatalf("upload returned %d: %s", rec.Code, rec.Body.String())
	}
	if resp["status"] != "duplicate" || resp["sbom_id"] != existingID.String() {
		t.Fatalf("response = %+v, want duplicate sbom_id=%s", resp, existingID)
	}
}

func TestUploadHandler_PendingJob_WorkloadSensitivity(t *testing.T) {
	cfg := testUploadConfig(t)
	jobID := uuid.New()
	store := &fakeUploadStore{
		hashExists: true,
		pendingJob: &models.IngestionJob{
			JobID:        jobID,
			Cluster:      cfg.ClusterName,
			Namespace:    "shop",
			Project:      "api",
			Origin:       "cluster-scan",
			WorkloadKind: "Deployment",
			WorkloadName: "api-blue",
			WorkloadUID:  "11111111-1111-1111-1111-111111111111",
		},
	}
	h := localUploadHandler(cfg, store)

	sameReq := httptest.NewRequest(http.MethodPost,
		"/api/v1/sboms/upload?namespace=shop&project=api&origin=cluster-scan&workload_kind=Deployment&workload_name=api-blue&workload_uid=11111111-1111-1111-1111-111111111111",
		bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
	sameReq.Header.Set("X-Filename", "app.cdx.json")
	sameRec := httptest.NewRecorder()
	h.ServeHTTP(sameRec, sameReq)
	var sameResp map[string]string
	if sameRec.Code != http.StatusAccepted || json.Unmarshal(sameRec.Body.Bytes(), &sameResp) != nil {
		t.Fatalf("same workload pending upload returned %d: %s", sameRec.Code, sameRec.Body.String())
	}
	if sameResp["status"] != "pending" || sameResp["job_id"] != jobID.String() {
		t.Fatalf("same workload response = %+v, want pending job %s", sameResp, jobID)
	}

	otherReq := httptest.NewRequest(http.MethodPost,
		"/api/v1/sboms/upload?namespace=shop&project=api&origin=cluster-scan&workload_kind=Deployment&workload_name=api-green&workload_uid=22222222-2222-2222-2222-222222222222",
		bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
	otherReq.Header.Set("X-Filename", "app.cdx.json")
	otherRec := httptest.NewRecorder()
	h.ServeHTTP(otherRec, otherReq)
	if otherRec.Code != http.StatusConflict {
		t.Fatalf("other workload pending upload returned %d, want 409: %s", otherRec.Code, otherRec.Body.String())
	}
}

func TestUploadHandler_KnownContentQueuedOtherOwnership_Conflict(t *testing.T) {
	cfg := testUploadConfig(t)
	// Hash exists in queue, but sbomOwner is nil (not yet ingested into sboms)
	store := &fakeUploadStore{
		hashExists: true,
	}
	h := localUploadHandler(cfg, store)

	// Upload for a different project
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?namespace=shop&project=worker", bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
	req.Header.Set("X-Filename", "app.cdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when identical content is queued, got %d: %s", rec.Code, rec.Body.String())
	}
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_KnownContentOtherOrigin_Reused(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{
		sbomOwner: &clickhouse.ImageSBOMRef{
			SBOMID:    uuid.New(),
			Cluster:   cfg.ClusterName,
			Namespace: cfg.Namespace,
			Project:   cfg.Project,
			Origin:    "",
		},
	}
	h := localUploadHandler(cfg, store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?origin=ci", bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
	req.Header.Set("X-Filename", "app.cdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var resp map[string]any
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &resp) != nil {
		t.Fatalf("upload returned %d: %s", rec.Code, rec.Body.String())
	}
	if resp["status"] != "reused" || store.clonedOrigin != "ci" {
		t.Fatalf("response=%v cloned origin=%q, want reused for ci", resp, store.clonedOrigin)
	}
	if len(store.enqueuedJobs) != 0 {
		t.Fatalf("reused content enqueued %d jobs", len(store.enqueuedJobs))
	}
}

func TestUploadHandler_KnownContentPendingOtherOrigin_Conflict(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{
		hashExists: true,
		pendingJob: &models.IngestionJob{
			JobID:     uuid.New(),
			Cluster:   cfg.ClusterName,
			Namespace: cfg.Namespace,
			Project:   cfg.Project,
			Origin:    "",
		},
	}
	h := localUploadHandler(cfg, store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?origin=ci", bytes.NewReader([]byte(`{"bomFormat":"CycloneDX"}`)))
	req.Header.Set("X-Filename", "app.cdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("upload returned %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if len(store.enqueuedJobs) != 0 {
		t.Fatalf("queued content enqueued %d jobs", len(store.enqueuedJobs))
	}
}

func TestUploadHandler_OversizedBody(t *testing.T) {
	cfg := testUploadConfig(t) // MaxUploadSizeMB: 1
	h := localUploadHandler(cfg, &fakeUploadStore{})

	oversized := bytes.Repeat([]byte("a"), (1<<20)+1) // 1 byte over the 1MB limit
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader(oversized))
	req.Header.Set("X-Filename", "huge.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413 for oversized body, got %d", rec.Code)
	}
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_DocumentLimitCapsUpload(t *testing.T) {
	cfg := testUploadConfig(t)
	cfg.MaxUploadSizeMB = 5
	cfg.MaxDocumentSizeMB = 1
	h := localUploadHandler(cfg, &fakeUploadStore{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader(bytes.Repeat([]byte("a"), (1<<20)+1)))
	req.Header.Set("X-Filename", "huge.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413 above the worker document limit, got %d", rec.Code)
	}
}

func TestUploadHandler_ClusterQueryParamOverride(t *testing.T) {
	cfg := testUploadConfig(t) // ClusterName: "default-cluster"
	store := &fakeUploadStore{}
	h := localUploadHandler(cfg, store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?cluster=staging-us-east", bytes.NewReader([]byte(`{"@context":"openvex"}`)))
	req.Header.Set("X-Filename", "advisory.openvex.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["cluster"] != "staging-us-east" {
		t.Errorf("expected cluster=staging-us-east in response, got %q", resp["cluster"])
	}
	if resp["job_type"] != "vex" {
		t.Errorf("expected job_type=vex, got %q", resp["job_type"])
	}

	if len(store.enqueuedJobs) != 1 {
		t.Fatalf("expected 1 enqueued job, got %d", len(store.enqueuedJobs))
	}
	if got := store.enqueuedJobs[0].Cluster; got != "staging-us-east" {
		t.Errorf("enqueued job cluster = %q, want query param override staging-us-east", got)
	}
}

func TestUploadHandler_HashCheckErrorReturns500(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{hashExistsErr: errors.New("clickhouse unavailable")}
	h := localUploadHandler(cfg, store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("X-Filename", "app.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when hash check fails, got %d", rec.Code)
	}
}

func TestUploadHandler_InvalidVEXContent_Returns400(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{}
	h := localUploadHandler(cfg, store)

	// Valid JSON, but not a VEX document: no @context and no statements.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("X-Filename", "broken.openvex.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid VEX content, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.enqueuedJobs) != 0 {
		t.Errorf("invalid VEX content must not enqueue a job")
	}
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_InvalidSBOMContent_Returns400(t *testing.T) {
	// Payloads that must never reach the queue. The trailing-data and bare-null
	// cases are regressions: json.Decoder.Decode reads exactly one JSON value
	// and ignores whatever follows it, and `null` decodes cleanly into any
	// struct — so a probe-struct-based check accepted all three with a 202 and
	// pushed the failure down into the worker.
	tests := []struct {
		name string
		body string
	}{
		{"not json at all", `this is not json at all`},
		{"trailing data after object", `{"spdxVersion":"SPDX-2.3"} this is not json`},
		{"two concatenated objects", `{"a":1}{"b":2}`},
		// dec.More() is `peek() != ']' && peek() != '}'`, so a trailing bracket
		// or brace reported "no more data" and these slipped through as valid.
		// Only a second Decode returning io.EOF rules them out.
		{"trailing close bracket", `{"spdxVersion":"SPDX-2.3"}]`},
		{"trailing close brace", `{"spdxVersion":"SPDX-2.3"}}`},
		{"trailing bracket then junk", `{"spdxVersion":"SPDX-2.3"}] garbage`},
		{"bare null", `null`},
		{"bare string", `"just-a-string"`},
		{"bare number", `42`},
		{"top-level array", `[1,2,3]`},
		{"truncated object", `{"spdxVersion":`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testUploadConfig(t)
			store := &fakeUploadStore{}
			h := localUploadHandler(cfg, store)

			req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(tc.body)))
			req.Header.Set("X-Filename", "broken.spdx.json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %q, got %d: %s", tc.body, rec.Code, rec.Body.String())
			}
			if len(store.enqueuedJobs) != 0 {
				t.Errorf("invalid SBOM content must not enqueue a job")
			}
			assertNoFilesInPushedDir(t, cfg)
		})
	}
}

func TestUploadHandler_ValidSBOMShapes_Accepted(t *testing.T) {
	// The stricter validation must not start rejecting legitimate SBOMs. Any
	// JSON object is accepted — format detection stays in the parsing worker,
	// so an unrecognized-but-well-formed object still has to get through.
	tests := []struct {
		name string
		body string
	}{
		{"spdx", `{"spdxVersion":"SPDX-2.3","name":"demo"}`},
		{"cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5"}`},
		{"in-toto envelope", `{"predicateType":"https://spdx.dev/Document","predicate":{}}`},
		{"unrecognized but well-formed", `{"some":"json"}`},
		{"empty object", `{}`},
		{"object with leading whitespace", "\n\t  {\"spdxVersion\":\"SPDX-2.3\"}\n"},
		{"object with trailing whitespace", "{\"spdxVersion\":\"SPDX-2.3\"}  \n\t "},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testUploadConfig(t)
			store := &fakeUploadStore{}
			h := localUploadHandler(cfg, store)

			req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(tc.body)))
			req.Header.Set("X-Filename", "project.spdx.json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusAccepted {
				t.Fatalf("expected 202 for %q, got %d: %s", tc.body, rec.Code, rec.Body.String())
			}
			if len(store.enqueuedJobs) != 1 {
				t.Errorf("expected 1 enqueued job, got %d", len(store.enqueuedJobs))
			}
		})
	}
}

func TestUploadHandler_EmptyBody_Returns400(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{}
	h := localUploadHandler(cfg, store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader(nil))
	req.Header.Set("X-Filename", "empty.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty body, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.enqueuedJobs) != 0 {
		t.Errorf("empty body must not enqueue a job")
	}
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_EmptyBodyWithImage_FetchesRegistryAttestation(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{}
	digest := "sha256:" + strings.Repeat("c", 64)
	h := uploadHandler(uploadDeps{
		cfg:            cfg,
		store:          store,
		imageDedupLock: claimlock.LocalKeyed(),
		localWritable:  true,
		fetchAttestation: func(_ context.Context, imageRef string) (*ociregistry.Attestation, error) {
			return &ociregistry.Attestation{
				ImageRef:      imageRef,
				Digest:        digest,
				EnvelopeBytes: []byte(`{"predicateType":"https://spdx.dev/Document","predicate":{"spdxVersion":"SPDX-2.3","name":"att-app"}}`),
				PredicateType: ociregistry.PredicateSPDX,
			}, nil
		},
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload?image=ghcr.io/org/app@"+digest, bytes.NewReader(nil))
	req.Header.Set("X-Filename", "att.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.enqueuedJobs) != 1 || store.enqueuedJobs[0].Origin != "registry" || store.enqueuedJobs[0].ImageDigest != digest {
		t.Fatalf("enqueuedJobs = %+v", store.enqueuedJobs)
	}
}

func TestUploadHandler_EnqueueFailure_CleansUpFile(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{enqueueErr: errors.New("clickhouse insert failed")}
	h := localUploadHandler(cfg, store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(`{"spdxVersion":"SPDX-2.3"}`)))
	req.Header.Set("X-Filename", "project.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when enqueue fails, got %d: %s", rec.Code, rec.Body.String())
	}

	// The file was renamed into place before EnqueueJobs was called; the
	// handler's best-effort cleanup must remove it on failure.
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_PathTraversalFilename_IsNeutralized(t *testing.T) {
	tests := []struct {
		name     string
		filename string
	}{
		{"relative traversal", "../../../etc/passwd.spdx.json"},
		{"absolute path", "/etc/passwd.spdx.json"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testUploadConfig(t)
			store := &fakeUploadStore{}
			h := localUploadHandler(cfg, store)

			req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(`{"spdxVersion":"SPDX-2.3"}`)))
			req.Header.Set("X-Filename", tc.filename)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusAccepted {
				t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
			}
			if len(store.enqueuedJobs) != 1 {
				t.Fatalf("expected 1 enqueued job, got %d", len(store.enqueuedJobs))
			}

			// filepath.Base (applied to X-Filename before it ever reaches disk)
			// must have stripped every directory component.
			job := store.enqueuedJobs[0]
			if strings.Contains(job.SourceFile, "..") {
				t.Errorf("source file retains traversal component: %q", job.SourceFile)
			}
			if !strings.HasPrefix(job.SourceFile, "pushed"+string(filepath.Separator)) {
				t.Errorf("source file escaped pushed/ prefix: %q", job.SourceFile)
			}

			absPath := filepath.Join(cfg.SBOMDir, job.SourceFile)
			if !strings.HasPrefix(absPath, filepath.Clean(cfg.SBOMDir)+string(filepath.Separator)) {
				t.Errorf("resolved path escaped SBOM_DIR: %q", absPath)
			}
			if _, err := os.Stat(absPath); err != nil {
				t.Errorf("expected file written at %s: %v", absPath, err)
			}
		})
	}
}

// --- S3 push-routing tests (#135 follow-up) -------------------------------

func TestUploadHandler_S3Push_HappyPath(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{}
	s3Store := &fakeS3Store{}
	pushBucket := config.S3BucketConfig{Name: "push-bucket", Prefix: "myprefix"}
	h := uploadHandler(uploadDeps{
		cfg:        cfg,
		store:      store,
		s3Store:    s3Store,
		pushBucket: pushBucket,
		useS3Push:  true,
	})

	body := []byte(`{"spdxVersion": "SPDX-2.3"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader(body))
	req.Header.Set("X-Filename", "project.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}

	if len(s3Store.puts) != 1 {
		t.Fatalf("expected 1 S3 PutObject call, got %d", len(s3Store.puts))
	}
	put := s3Store.puts[0]
	if put.bucket != "push-bucket" {
		t.Errorf("PutObject bucket = %q, want push-bucket", put.bucket)
	}
	if !strings.HasPrefix(put.key, "myprefix/pushed/") {
		t.Errorf("PutObject key = %q, want prefix myprefix/pushed/", put.key)
	}
	if !strings.HasSuffix(put.key, "-project.spdx.json") {
		t.Errorf("PutObject key = %q, want suffix -project.spdx.json", put.key)
	}
	if put.size != int64(len(body)) {
		t.Errorf("PutObject size = %d, want %d", put.size, len(body))
	}
	if !bytes.Equal(put.body, body) {
		t.Errorf("PutObject body = %q, want %q", put.body, body)
	}

	if len(store.enqueuedJobs) != 1 {
		t.Fatalf("expected 1 enqueued job, got %d", len(store.enqueuedJobs))
	}
	job := store.enqueuedJobs[0]
	wantSource := "s3://push-bucket/" + put.key
	if job.SourceFile != wantSource {
		t.Errorf("enqueued job source file = %q, want %q", job.SourceFile, wantSource)
	}

	// Routing to S3 must not leave anything on the local filesystem.
	assertNoFilesInPushedDir(t, cfg)
}

func TestUploadHandler_S3Push_PutObjectFailure(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{}
	s3Store := &fakeS3Store{putErr: errors.New("s3 unavailable")}
	pushBucket := config.S3BucketConfig{Name: "push-bucket"}
	h := uploadHandler(uploadDeps{
		cfg:        cfg,
		store:      store,
		s3Store:    s3Store,
		pushBucket: pushBucket,
		useS3Push:  true,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(`{"spdxVersion":"SPDX-2.3"}`)))
	req.Header.Set("X-Filename", "project.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when S3 put fails, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.enqueuedJobs) != 0 {
		t.Errorf("must not enqueue a job when S3 put fails")
	}
}

func TestUploadHandler_S3Push_EnqueueFailure_RemovesObject(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &fakeUploadStore{enqueueErr: errors.New("clickhouse insert failed")}
	s3Store := &fakeS3Store{}
	pushBucket := config.S3BucketConfig{Name: "push-bucket"}
	h := uploadHandler(uploadDeps{
		cfg:        cfg,
		store:      store,
		s3Store:    s3Store,
		pushBucket: pushBucket,
		useS3Push:  true,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sboms/upload", bytes.NewReader([]byte(`{"spdxVersion":"SPDX-2.3"}`)))
	req.Header.Set("X-Filename", "project.spdx.json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when enqueue fails, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(s3Store.puts) != 1 {
		t.Fatalf("expected the object to have been put once, got %d", len(s3Store.puts))
	}
	wantKey := s3Store.puts[0].key
	if len(s3Store.removedKeys) != 1 {
		t.Fatalf("expected 1 RemoveObject cleanup call, got %d", len(s3Store.removedKeys))
	}
	if got := s3Store.removedKeys[0]; got != "push-bucket/"+wantKey {
		t.Errorf("RemoveObject target = %q, want push-bucket/%s", got, wantKey)
	}
}

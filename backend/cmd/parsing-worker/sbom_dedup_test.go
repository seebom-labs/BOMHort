package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/sbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type fakeSBOMDedupStore struct {
	ownerRef   *clickhouse.ImageSBOMRef
	existing   map[uuid.UUID]bool
	earlierJob *models.IngestionJob
}

func (f *fakeSBOMDedupStore) FindSBOMByHashOwner(_ context.Context, hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*clickhouse.ImageSBOMRef, error) {
	if f.ownerRef != nil &&
		f.ownerRef.SHA256Hash == hash &&
		f.ownerRef.Cluster == cluster &&
		f.ownerRef.Namespace == namespace &&
		f.ownerRef.Project == project &&
		f.ownerRef.Origin == origin &&
		f.ownerRef.WorkloadKind == workloadKind &&
		f.ownerRef.WorkloadName == workloadName &&
		f.ownerRef.WorkloadUID == workloadUID {
		return f.ownerRef, nil
	}
	return nil, nil
}

func (f *fakeSBOMDedupStore) SBOMExists(_ context.Context, sbomID interface{}) (bool, error) {
	id, ok := sbomID.(uuid.UUID)
	if !ok {
		return false, nil
	}
	return f.existing[id], nil
}

func (f *fakeSBOMDedupStore) FindEarlierActiveSBOMJob(_ context.Context, _ string, job models.IngestionJob) (*models.IngestionJob, error) {
	if f.earlierJob != nil && f.earlierJob.JobID != job.JobID {
		return f.earlierJob, nil
	}
	return nil, nil
}

type fakeVEXCopier struct {
	calls []struct {
		sourceID, targetID          uuid.UUID
		cluster, namespace, project string
	}
}

func (f *fakeVEXCopier) CloneUploadedScopedVEX(_ context.Context, sourceID, targetID uuid.UUID, cluster, namespace, project string) error {
	f.calls = append(f.calls, struct {
		sourceID, targetID          uuid.UUID
		cluster, namespace, project string
	}{sourceID, targetID, cluster, namespace, project})
	return nil
}

func TestPrepareSBOMTarget(t *testing.T) {
	hash := strings.Repeat("a", 64)
	baseID := uuid.NewSHA1(uuid.NameSpaceDNS, []byte(hash))

	newResult := func() *sbom.ParseResult {
		return &sbom.ParseResult{
			SBOM:     models.SBOM{SBOMID: baseID, SHA256Hash: hash},
			Packages: models.SBOMPackages{SBOMID: baseID},
		}
	}

	t.Run("image key is opt-in", func(t *testing.T) {
		hash := strings.Repeat("a", 64)
		digest := "sha256:" + strings.Repeat("b", 64)
		baseID := uuid.NewSHA1(uuid.NameSpaceDNS, []byte(hash))
		for _, enabled := range []bool{false, true} {
			result := &sbom.ParseResult{SBOM: models.SBOM{SBOMID: baseID, SHA256Hash: hash, ImageRef: "app:1"}, Packages: models.SBOMPackages{SBOMID: baseID}}
			own := ownership{project: "second"}
			store := &fakeSBOMDedupStore{existing: map[uuid.UUID]bool{baseID: true}}
			job := models.IngestionJob{ImageDigest: digest}
			skip, _, err := prepareSBOMTarget(context.Background(), store, job, own, result, enabled)
			key := hash
			if enabled {
				key = digest
			}
			want, idErr := clickhouse.DeterministicCloneID(key, result.SBOM.ImageRef, "", "", own.project, "", "", "", "")
			if err != nil || idErr != nil || skip || result.SBOM.SBOMID != want {
				t.Fatalf("image dedup enabled=%v: skip=%v id=%s want=%s err=%v/%v", enabled, skip, result.SBOM.SBOMID, want, err, idErr)
			}
		}
	})

	t.Run("first ingest keeps base hash UUID", func(t *testing.T) {
		res := newResult()
		store := &fakeSBOMDedupStore{existing: map[uuid.UUID]bool{}}
		own := ownership{cluster: "prod", namespace: "team", project: "api", origin: "ci"}

		skip, cloneVEXFrom, err := prepareSBOMTarget(context.Background(), store, models.IngestionJob{JobID: uuid.New(), CreatedAt: time.Now(), SHA256Hash: hash}, own, res, false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if skip || cloneVEXFrom != uuid.Nil || res.SBOM.SBOMID != baseID || res.Packages.SBOMID != baseID {
			t.Fatalf("got skip=%v cloneVEXFrom=%s sbomID=%s pkgID=%s, want first ingest with baseID=%s",
				skip, cloneVEXFrom, res.SBOM.SBOMID, res.Packages.SBOMID, baseID)
		}
	})

	t.Run("earlier active job defers instead of racing base UUID", func(t *testing.T) {
		res := newResult()
		earlier := &models.IngestionJob{JobID: uuid.New(), CreatedAt: time.Now().Add(-time.Second), SHA256Hash: hash}
		store := &fakeSBOMDedupStore{
			existing:   map[uuid.UUID]bool{},
			earlierJob: earlier,
		}
		own := ownership{cluster: "prod", namespace: "team", project: "worker", origin: "ci"}

		skip, cloneVEXFrom, err := prepareSBOMTarget(context.Background(), store, models.IngestionJob{JobID: uuid.New(), CreatedAt: time.Now(), SHA256Hash: hash}, own, res, false)
		var dErr *deferError
		if !errors.As(err, &dErr) {
			t.Fatalf("expected *deferError, got err=%v (skip=%v cloneVEXFrom=%s)", err, skip, cloneVEXFrom)
		}
	})

	t.Run("concurrent different owner derives deterministic clone ID", func(t *testing.T) {
		res := newResult()
		own := ownership{
			cluster: "prod", namespace: "team", project: "worker", origin: "ci",
			workloadKind: "Deployment", workloadName: "worker", workloadUID: "uid-2",
		}
		wantID, err := clickhouse.DeterministicCloneID(hash, "", own.cluster, own.namespace, own.project, own.origin, own.workloadKind, own.workloadName, own.workloadUID)
		if err != nil {
			t.Fatal(err)
		}
		store := &fakeSBOMDedupStore{existing: map[uuid.UUID]bool{baseID: true}}

		skip, cloneVEXFrom, err := prepareSBOMTarget(context.Background(), store, models.IngestionJob{JobID: uuid.New(), CreatedAt: time.Now(), SHA256Hash: hash}, own, res, false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if skip || cloneVEXFrom != baseID || res.SBOM.SBOMID != wantID || res.Packages.SBOMID != wantID {
			t.Fatalf("got skip=%v cloneVEXFrom=%s sbomID=%s pkgID=%s, want cloneID=%s from baseID=%s",
				skip, cloneVEXFrom, res.SBOM.SBOMID, res.Packages.SBOMID, wantID, baseID)
		}

		copier := &fakeVEXCopier{}
		if err := cloneScopedVEXIfNeeded(context.Background(), copier, cloneVEXFrom, res.SBOM.SBOMID, own); err != nil {
			t.Fatalf("cloneScopedVEXIfNeeded: %v", err)
		}
		if len(copier.calls) != 1 || copier.calls[0].sourceID != baseID || copier.calls[0].targetID != wantID || copier.calls[0].project != "worker" {
			t.Fatalf("unexpected VEX clone calls: %+v", copier.calls)
		}
	})

	t.Run("same owner already ingested skips even on second job", func(t *testing.T) {
		res := newResult()
		own := ownership{cluster: "prod", namespace: "team", project: "worker", origin: "ci"}
		existingCloneID, err := clickhouse.DeterministicCloneID(hash, "", own.cluster, own.namespace, own.project, own.origin, "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		store := &fakeSBOMDedupStore{
			ownerRef: &clickhouse.ImageSBOMRef{
				SBOMID:     existingCloneID,
				SHA256Hash: hash,
				Cluster:    own.cluster,
				Namespace:  own.namespace,
				Project:    own.project,
				Origin:     own.origin,
			},
			existing: map[uuid.UUID]bool{baseID: true, existingCloneID: true},
		}

		skip, cloneVEXFrom, err := prepareSBOMTarget(context.Background(), store, models.IngestionJob{JobID: uuid.New(), CreatedAt: time.Now(), SHA256Hash: hash}, own, res, false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !skip || cloneVEXFrom != uuid.Nil || res.SBOM.SBOMID != existingCloneID {
			t.Fatalf("got skip=%v cloneVEXFrom=%s sbomID=%s, want skip=true sbomID=%s",
				skip, cloneVEXFrom, res.SBOM.SBOMID, existingCloneID)
		}
	})

	t.Run("deterministic clone already exists skips without owner record", func(t *testing.T) {
		res := newResult()
		own := ownership{cluster: "prod", namespace: "team", project: "worker", origin: "ci"}
		cloneID, err := clickhouse.DeterministicCloneID(hash, "", own.cluster, own.namespace, own.project, own.origin, "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		store := &fakeSBOMDedupStore{
			existing: map[uuid.UUID]bool{baseID: true, cloneID: true},
		}

		skip, cloneVEXFrom, err := prepareSBOMTarget(context.Background(), store, models.IngestionJob{JobID: uuid.New(), CreatedAt: time.Now(), SHA256Hash: hash}, own, res, false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !skip || cloneVEXFrom != uuid.Nil || res.SBOM.SBOMID != cloneID {
			t.Fatalf("got skip=%v cloneVEXFrom=%s sbomID=%s, want skip=true cloneID=%s", skip, cloneVEXFrom, res.SBOM.SBOMID, cloneID)
		}
	})
}

type fakePipelineSBOMStore struct {
	byOwner         map[string]clickhouse.ImageSBOMRef
	sboms           map[uuid.UUID]models.SBOM
	earlierJob      *models.IngestionJob
	insertSBOMCalls int
	insertPkgCalls  int
	cloneVEXCalls   int
}

func newFakePipelineSBOMStore() *fakePipelineSBOMStore {
	return &fakePipelineSBOMStore{
		byOwner: make(map[string]clickhouse.ImageSBOMRef),
		sboms:   make(map[uuid.UUID]models.SBOM),
	}
}

func ownerKey(hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) string {
	return strings.Join([]string{hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID}, "\x00")
}

func (f *fakePipelineSBOMStore) FindSBOMByHashOwner(_ context.Context, hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*clickhouse.ImageSBOMRef, error) {
	if ref, ok := f.byOwner[ownerKey(hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID)]; ok {
		return &ref, nil
	}
	return nil, nil
}

func (f *fakePipelineSBOMStore) SBOMExists(_ context.Context, sbomID interface{}) (bool, error) {
	id, ok := sbomID.(uuid.UUID)
	if !ok {
		return false, nil
	}
	_, exists := f.sboms[id]
	return exists, nil
}

func (f *fakePipelineSBOMStore) FindEarlierActiveSBOMJob(_ context.Context, _ string, job models.IngestionJob) (*models.IngestionJob, error) {
	if f.earlierJob != nil && f.earlierJob.JobID != job.JobID {
		return f.earlierJob, nil
	}
	return nil, nil
}

func (f *fakePipelineSBOMStore) CloneUploadedScopedVEX(_ context.Context, _, _ uuid.UUID, _, _, _ string) error {
	f.cloneVEXCalls++
	return nil
}

func (f *fakePipelineSBOMStore) ResolveSBOMsByProductRef(_ context.Context, _ string) ([]clickhouse.SBOMScopeTarget, error) {
	return nil, nil
}

func (f *fakePipelineSBOMStore) QueryUnscopedVEXStatements(_ context.Context) ([]models.VEXStatement, error) {
	return nil, nil
}

func (f *fakePipelineSBOMStore) InsertVEXStatements(_ context.Context, _ []models.VEXStatement) error {
	return nil
}

func (f *fakePipelineSBOMStore) DeleteUnscopedVEXStatements(_ context.Context, _ []string) error {
	return nil
}

func (f *fakePipelineSBOMStore) ApplyVEXReachability(_ context.Context, _, _, _, _, _, _ string, _ time.Time) error {
	return nil
}

func (f *fakePipelineSBOMStore) InsertSBOMPackages(_ context.Context, _ *models.SBOMPackages) error {
	f.insertPkgCalls++
	return nil
}

func (f *fakePipelineSBOMStore) InsertCrypto(_ context.Context, _ uuid.UUID, _ time.Time, _, _, _ string, _ []cbom.Asset, _ ...cbom.Evidence) error {
	return nil
}

func (f *fakePipelineSBOMStore) InsertVulnerabilities(_ context.Context, _ []models.Vulnerability) error {
	return nil
}

func (f *fakePipelineSBOMStore) InsertLicenseCompliance(_ context.Context, _ []models.LicenseCompliance) error {
	return nil
}

func (f *fakePipelineSBOMStore) InsertSBOM(_ context.Context, s *models.SBOM) error {
	f.insertSBOMCalls++
	f.sboms[s.SBOMID] = *s
	f.byOwner[ownerKey(s.SHA256Hash, s.Cluster, s.Namespace, s.Project, s.Origin, s.WorkloadKind, s.WorkloadName, s.WorkloadUID)] = clickhouse.ImageSBOMRef{
		SBOMID:       s.SBOMID,
		Cluster:      s.Cluster,
		Namespace:    s.Namespace,
		Project:      s.Project,
		SHA256Hash:   s.SHA256Hash,
		Origin:       s.Origin,
		WorkloadKind: s.WorkloadKind,
		WorkloadName: s.WorkloadName,
		WorkloadUID:  s.WorkloadUID,
	}
	return nil
}

func TestProcessSBOMJob_SameOwnerTwiceSkipsAndEarlyDeferSkipsRead(t *testing.T) {
	payload := []byte(`{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"app","documentNamespace":"https://example.com/spdx/app","creationInfo":{"created":"2025-01-01T00:00:00Z","creators":["Tool: test"]},"packages":[{"name":"app","SPDXID":"SPDXRef-Root","downloadLocation":"NONE","licenseDeclared":"MIT"}]}`)
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])

	store := newFakePipelineSBOMStore()
	cfg := &config.Config{SkipOSV: true}
	openCalls := 0
	open := func() (io.ReadCloser, error) {
		openCalls++
		return io.NopCloser(bytes.NewReader(payload)), nil
	}

	job := models.IngestionJob{
		JobID:      uuid.New(),
		CreatedAt:  time.Now(),
		SourceFile: "app.spdx.json",
		SHA256Hash: hash,
		JobType:    models.JobTypeSBOM,
		Cluster:    "prod",
		Namespace:  "team",
		Project:    "api",
		Origin:     "ci",
	}

	// Deferred retry while an earlier active SBOM job owns the base hash must not open or parse the document.
	store.earlierJob = &models.IngestionJob{JobID: uuid.New(), CreatedAt: job.CreatedAt.Add(-time.Second), SHA256Hash: hash}
	err := processSBOMJobWithStore(context.Background(), cfg, store, nil, nil, nil, nil, nil, nil, open, nil, nil, nil, job)
	var dErr *deferError
	if !errors.As(err, &dErr) || openCalls != 0 {
		t.Fatalf("early deferral got err=%v openCalls=%d, want *deferError with 0 opens", err, openCalls)
	}

	// Once the earlier job finishes, first ingest writes once; second ingest for the same owner & content skips cleanly.
	store.earlierJob = nil
	if err := processSBOMJobWithStore(context.Background(), cfg, store, nil, nil, nil, nil, nil, nil, open, nil, nil, nil, job); err != nil {
		t.Fatalf("first ingest: %v", err)
	}
	job2 := job
	job2.JobID = uuid.New()
	if err := processSBOMJobWithStore(context.Background(), cfg, store, nil, nil, nil, nil, nil, nil, open, nil, nil, nil, job2); err != nil {
		t.Fatalf("second same-owner ingest: %v", err)
	}
	if store.insertSBOMCalls != 1 || store.insertPkgCalls != 1 || store.cloneVEXCalls != 0 {
		t.Fatalf("unexpected write counts after same-owner repeat: sboms=%d pkgs=%d clones=%d",
			store.insertSBOMCalls, store.insertPkgCalls, store.cloneVEXCalls)
	}
}

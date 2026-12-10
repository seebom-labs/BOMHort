package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/docstore"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type backfillTestDB struct {
	doc                   *models.StoredDocument
	assets                []cbom.Asset
	evidence              cbom.Evidence
	inserted              int
	err                   error
	at                    time.Time
	candidates            []clickhouse.CryptoBackfillCandidate
	requestedReinspection bool
	packageRefs           []string
	packageRefsErr        error
	packages              *models.SBOMPackages
	licenses              []models.LicenseCompliance
	findings              []clickhouse.CryptoBackfillVulnerability
	findingsErr           error
	findingsRead          int
}

func (db *backfillTestDB) CryptoBackfillPackages(context.Context, uuid.UUID) (*models.SBOMPackages, error) {
	if db.packages != nil {
		return db.packages, db.packageRefsErr
	}
	return &models.SBOMPackages{PackageSPDXIDs: db.packageRefs}, db.packageRefsErr
}

func (db *backfillTestDB) CryptoBackfillLicenses(context.Context, uuid.UUID) ([]models.LicenseCompliance, error) {
	return db.licenses, nil
}

func (db *backfillTestDB) CryptoBackfillVulnerabilities(context.Context, uuid.UUID) ([]clickhouse.CryptoBackfillVulnerability, error) {
	db.findingsRead++
	return db.findings, db.findingsErr
}

func (db *backfillTestDB) CryptoBackfillCandidates(_ context.Context, after uuid.UUID, _ uint64, reinspect bool) ([]clickhouse.CryptoBackfillCandidate, error) {
	db.requestedReinspection = reinspect
	if after != uuid.Nil {
		return nil, nil
	}
	return db.candidates, nil
}
func (db *backfillTestDB) QueryStoredDocument(context.Context, string) (*models.StoredDocument, error) {
	if db.doc == nil {
		return nil, clickhouse.ErrDocumentNotStored
	}
	return db.doc, nil
}
func (db *backfillTestDB) InsertCrypto(_ context.Context, _ uuid.UUID, at time.Time, _, _, _ string, assets []cbom.Asset, evidence ...cbom.Evidence) error {
	if db.err != nil {
		return db.err
	}
	db.inserted++
	db.assets = assets
	if len(evidence) > 0 {
		db.evidence = evidence[0]
	}
	db.at = at
	return nil
}

func TestBackfillCryptoDocument(t *testing.T) {
	ctx := context.Background()
	raw := []byte(`{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},{"type":"application","bom-ref":"endpoint","properties":[{"name":"tls:default:group","value":"X25519"}]}]}`)
	dir := t.TempDir()
	path := filepath.Join(dir, "source.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{SBOMDir: dir}
	candidate := clickhouse.CryptoBackfillCandidate{ID: uuid.New(), Source: "source.json", Hash: docstore.SHA256Hex(raw)}
	db := &backfillTestDB{}
	if err := backfillCryptoDocument(ctx, db, cfg, nil, nil, candidate); err != nil || db.inserted != 1 || len(db.assets) != 1 || len(db.evidence.Endpoints) != 1 || db.evidence.Endpoints[0].DefaultProbe.Group != "X25519" {
		t.Fatalf("local source: inserts %d, assets %+v, error %v", db.inserted, db.assets, err)
	}
	db.packageRefsErr = errors.New("package audit failed")
	if err := backfillCryptoDocument(ctx, db, cfg, nil, nil, candidate); err == nil || db.inserted != 1 {
		t.Fatalf("failed audit committed snapshot: inserts %d, error %v", db.inserted, err)
	}
	db.packageRefsErr = nil
	candidate.LatestCryptoAt = time.Now().Add(time.Hour).Truncate(time.Millisecond)
	if err := backfillCryptoDocument(ctx, db, cfg, nil, nil, candidate); err != nil || !db.at.After(candidate.LatestCryptoAt) {
		t.Fatalf("reinspection did not advance timestamp: %v, %v", db.at, err)
	}
	db.inserted = 1
	if err := os.WriteFile(path, []byte(`{"bomFormat":"CycloneDX"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := backfillCryptoDocument(ctx, db, cfg, nil, nil, candidate); err == nil || db.inserted != 1 {
		t.Fatalf("changed source accepted: %v", err)
	}
	store, err := docstore.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stored, err := store.Put(ctx, "original.json", raw)
	if err != nil {
		t.Fatal(err)
	}
	db.doc = &models.StoredDocument{StorageRef: stored.Ref, SHA256Hash: docstore.SHA256Hex(raw)}
	if err := backfillCryptoDocument(ctx, db, cfg, nil, store, candidate); err != nil || db.inserted != 2 {
		t.Fatalf("original: inserts %d, error %v", db.inserted, err)
	}
	db.doc.SHA256Hash = docstore.SHA256Hex([]byte("other"))
	if err := backfillCryptoDocument(ctx, db, cfg, nil, store, candidate); err == nil || db.inserted != 2 {
		t.Fatalf("changed original accepted: %v", err)
	}
	db.doc = nil
	candidate.Source = "missing.json"
	if err := backfillCryptoDocument(ctx, db, cfg, nil, nil, candidate); err == nil {
		t.Fatal("missing source accepted")
	}
	candidate.Source = "source.json"
	candidate.Hash = ""
	if err := backfillCryptoDocument(ctx, db, cfg, nil, nil, candidate); err == nil || db.inserted != 2 {
		t.Fatalf("unverifiable source accepted: %v", err)
	}
	candidate.Hash = docstore.SHA256Hex([]byte(`{"bomFormat":"CycloneDX"}`))
	db.err = errors.New("insert failed")
	if err := backfillCryptoDocument(ctx, db, cfg, nil, nil, candidate); err == nil || db.inserted != 2 {
		t.Fatalf("insert failure lost: %v", err)
	}
}

func TestRunCryptoBackfillReportsFailures(t *testing.T) {
	dir := t.TempDir()
	raw := []byte(`{"bomFormat":"CycloneDX","components":[]}`)
	if err := os.WriteFile(filepath.Join(dir, "source.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}

	db := &backfillTestDB{candidates: []clickhouse.CryptoBackfillCandidate{
		{ID: uuid.New(), Source: "missing.json", Hash: docstore.SHA256Hex(raw)},
		{ID: uuid.New(), Source: "source.json", Hash: docstore.SHA256Hex(raw)},
	}}
	err := runCryptoBackfill(context.Background(), db, &config.Config{SBOMDir: dir}, nil, nil, true)
	if err == nil || db.inserted != 1 || !db.requestedReinspection {
		t.Fatalf("error %v, inserts %d, reinspect %t", err, db.inserted, db.requestedReinspection)
	}
}

func TestAuditCryptoPackageRefs(t *testing.T) {
	assets := []cbom.Asset{{Ref: "rsa"}, {Ref: "rsa"}, {Ref: ""}, {Ref: "missing"}}
	matches, missing := auditCryptoPackageRefs(assets, []string{"rsa", "rsa", ""})
	if matches != 2 || missing != 1 {
		t.Fatalf("matches=%d missing=%d", matches, missing)
	}
}

func TestBackfillCryptoDocumentReconcilesFindingsWithoutMutation(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","bom-ref":"root","name":"app"}},"components":[{"type":"library","bom-ref":"lib","name":"lib","version":"1","purl":"pkg:generic/lib@1"},{"type":"cryptographic-asset","bom-ref":"rsa","name":"RSA","cryptoProperties":{"assetType":"algorithm"}}],"dependencies":[{"ref":"root","dependsOn":["lib"]}]}`)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "source.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	db := &backfillTestDB{
		packages: &models.SBOMPackages{
			PackageSPDXIDs: []string{"lib", "rsa"}, PackageNames: []string{"lib", "RSA"},
			PackageVersions: []string{"1", ""}, PackagePURLs: []string{"pkg:generic/lib@1", ""},
			PackageLicenses: []string{"MIT", "NOASSERTION"},
		},
		licenses: []models.LicenseCompliance{{LicenseID: "NOASSERTION", Category: "unknown", PackageCount: 1, NonCompliantPackages: []string{"RSA"}}},
		findings: []clickhouse.CryptoBackfillVulnerability{{PURL: "pkg:generic/lib@1", Depth: 2, Count: 1}},
	}
	candidate := clickhouse.CryptoBackfillCandidate{ID: uuid.New(), Source: "source.json", Hash: docstore.SHA256Hex(raw)}
	cfg := &config.Config{SBOMDir: dir}
	if err := backfillCryptoDocument(context.Background(), db, cfg, nil, nil, candidate); err != nil || db.findingsRead != 1 || db.inserted != 1 {
		t.Fatalf("reconciliation failed: findings reads %d, inserts %d, error %v", db.findingsRead, db.inserted, err)
	}
	if len(db.packages.PackageNames) != 2 || db.licenses[0].PackageCount != 1 || db.findings[0].Depth != 2 {
		t.Fatal("audit changed historical findings")
	}
	db.findingsErr = errors.New("findings query failed")
	if err := backfillCryptoDocument(context.Background(), db, cfg, nil, nil, candidate); err == nil || db.inserted != 1 {
		t.Fatalf("failed findings query committed snapshot: inserts %d, error %v", db.inserted, err)
	}
}

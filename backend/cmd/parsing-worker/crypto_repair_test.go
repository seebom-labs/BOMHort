package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type fakeCryptoRepairDB struct {
	backfillTestDB
	dbID     uuid.UUID
	applied  []clickhouse.CryptoRepairRecord
	applyErr error
}

func (db *fakeCryptoRepairDB) CryptoRepairDatabaseID(context.Context) (uuid.UUID, error) {
	return db.dbID, nil
}

func (db *fakeCryptoRepairDB) CryptoRepairDocument(context.Context, uuid.UUID) (*models.SBOM, error) {
	return &models.SBOM{}, nil
}

func (db *fakeCryptoRepairDB) ApplyCryptoRepair(_ context.Context, record clickhouse.CryptoRepairRecord) error {
	db.applied = append(db.applied, record)
	return db.applyErr
}

func TestCryptoRepairJournalReplaysAfterFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crypto-repair.json")
	id := uuid.New()
	record := clickhouse.CryptoRepairRecord{RepairID: uuid.New(), DatabaseID: uuid.New(), SBOMID: id, Packages: models.SBOMPackages{SBOMID: id}, Quality: 42}
	db := &fakeCryptoRepairDB{applyErr: errors.New("connection lost after mutation")}
	if err := saveCryptoRepair(path, record); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("journal permissions: %v %v", info, err)
	}
	if err := replayCryptoRepair(context.Background(), db, path); err == nil {
		t.Fatal("mutation failure was not reported")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("journal lost after failed repair: %v", err)
	}
	db.applyErr = nil
	if err := replayCryptoRepair(context.Background(), db, path); err != nil {
		t.Fatal(err)
	}
	if len(db.applied) != 2 || db.applied[0].SBOMID != record.SBOMID || db.applied[1].Quality != 42 {
		t.Fatalf("journal was not replayed: %#v", db.applied)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("completed journal not removed: %v", err)
	}
	if err := replayCryptoRepair(context.Background(), db, path); err != nil || len(db.applied) != 2 {
		t.Fatalf("empty recovery should do nothing: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"sbom_id":`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := replayCryptoRepair(context.Background(), db, path); err == nil || len(db.applied) != 2 {
		t.Fatal("invalid journal was accepted")
	}
	if err := saveCryptoRepair(path, record); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.Replace(string(data), `"quality":42`, `"quality":43`, 1))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := replayCryptoRepair(context.Background(), db, path); err == nil || len(db.applied) != 2 {
		t.Fatal("altered journal was accepted")
	}
}

func TestCryptoRepairExcludesConcurrentRunner(t *testing.T) {
	dir := t.TempDir()
	lock, err := os.OpenFile(filepath.Join(dir, "crypto-repair.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if err := runCryptoRepair(context.Background(), &fakeCryptoRepairDB{}, &config.Config{}, nil, nil, dir); err == nil {
		t.Fatal("concurrent repair was accepted")
	}
}

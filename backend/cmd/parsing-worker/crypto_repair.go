package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"syscall"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/docstore"
	s3client "github.com/seebom-labs/bomhort/backend/internal/s3"
	"github.com/seebom-labs/bomhort/backend/internal/sanitize"
	"github.com/seebom-labs/bomhort/backend/internal/sbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type cryptoRepairDB interface {
	cryptoBackfillDB
	CryptoRepairDatabaseID(context.Context) (uuid.UUID, error)
	CryptoRepairDocument(context.Context, uuid.UUID) (*models.SBOM, error)
	ApplyCryptoRepair(context.Context, clickhouse.CryptoRepairRecord) error
}

func runCryptoRepair(ctx context.Context, db cryptoRepairDB, cfg *config.Config, s3c *s3client.Client, originals docstore.Store, dir string) error {
	lock, err := os.OpenFile(filepath.Join(dir, "crypto-repair.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("open repair lock: %w", err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("repair journal is locked: %w", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	journal := filepath.Join(dir, "crypto-repair.json")
	if err := replayCryptoRepair(ctx, db, journal); err != nil {
		return err
	}
	var cursor uuid.UUID
	var repaired, failed int
	for {
		candidates, err := db.CryptoBackfillCandidates(ctx, cursor, 100, true)
		if err != nil {
			return err
		}
		if len(candidates) == 0 {
			break
		}
		for _, candidate := range candidates {
			cursor = candidate.ID
			record, err := makeCryptoRepairRecord(ctx, db, cfg, s3c, originals, candidate)
			if err != nil {
				source := sanitize.LogParam(filepath.Base(candidate.Source))
				hash := candidate.Hash
				if len(hash) > 12 {
					hash = hash[:12]
				}
				log.Printf("ERROR: crypto repair sbom_id=%s source=%q sha256=%s: %s",
					candidate.ID, source, hash, sanitize.LogParam(err.Error()))
				failed++
				continue
			}
			if record == nil {
				continue
			}
			if err := saveCryptoRepair(journal, *record); err != nil {
				return err
			}
			if err := replayCryptoRepair(ctx, db, journal); err != nil {
				return err
			}
			source := sanitize.LogParam(filepath.Base(candidate.Source))
			hash := candidate.Hash
			if len(hash) > 12 {
				hash = hash[:12]
			}
			log.Printf("Crypto repair completed: sbom_id=%s source=%q sha256=%s packages=%d licenses=%d vulnerability_groups=%d",
				candidate.ID, source, hash, len(record.Packages.PackageNames), len(record.Licenses), len(record.Findings))
			repaired++
		}
		log.Printf("Crypto repair progress: %d repaired, %d require investigation", repaired, failed)
	}
	if failed > 0 {
		return fmt.Errorf("%d documents require investigation; do not assume repair is complete", failed)
	}
	return nil
}

func makeCryptoRepairRecord(ctx context.Context, db cryptoRepairDB, cfg *config.Config, s3c *s3client.Client, originals docstore.Store, candidate clickhouse.CryptoBackfillCandidate) (*clickhouse.CryptoRepairRecord, error) {
	raw, err := verifiedCryptoSource(ctx, db, cfg, s3c, originals, candidate)
	if err != nil {
		return nil, err
	}
	parsed, err := sbom.Parse(bytes.NewReader(raw), candidate.Source, candidate.Hash, false)
	if err != nil {
		return nil, err
	}
	if len(parsed.CryptoAssets) == 0 {
		return nil, nil
	}
	if err := validateRepairReferences(raw); err != nil {
		return nil, err
	}
	packages, err := db.CryptoBackfillPackages(ctx, candidate.ID)
	if err != nil {
		return nil, err
	}
	if packages == nil {
		return nil, fmt.Errorf("package snapshot is missing")
	}
	corrected, removed, err := planCryptoPackageRepair(*packages, parsed.Packages, parsed.CryptoAssets)
	if err != nil {
		return nil, err
	}
	if len(removed) == 0 {
		return nil, nil
	}
	decisions, err := db.CryptoBackfillLicenses(ctx, candidate.ID)
	if err != nil {
		return nil, err
	}
	licenses, err := planCryptoLicenseRepair(*packages, removed, decisions)
	if err != nil {
		return nil, err
	}
	findings, err := db.CryptoBackfillVulnerabilities(ctx, candidate.ID)
	if err != nil {
		return nil, err
	}
	impacts, err := planCryptoVulnerabilityRepair(*packages, corrected, removed, findings)
	if err != nil {
		return nil, err
	}
	databaseID, err := db.CryptoRepairDatabaseID(ctx)
	if err != nil {
		return nil, err
	}
	document, err := db.CryptoRepairDocument(ctx, candidate.ID)
	if err != nil {
		return nil, err
	}
	parsed.SBOM.CreationDate = document.CreationDate
	score, flags := sbom.EvaluateQualityAt(&parsed.SBOM, &parsed.Packages, document.IngestedAt)
	record := &clickhouse.CryptoRepairRecord{
		RepairID: uuid.New(), DatabaseID: databaseID, SBOMID: candidate.ID, Packages: corrected, Licenses: licenses, Quality: score, Flags: flags,
	}
	for _, impact := range impacts {
		record.Findings = append(record.Findings, clickhouse.CryptoRepairVulnerability{PURL: impact.PURL, Delete: impact.Delete, Depth: impact.Depth})
	}
	return record, nil
}

func saveCryptoRepair(path string, record clickhouse.CryptoRepairRecord) error {
	payload, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode repair journal: %w", err)
	}
	hash := sha256.Sum256(payload)
	data, err := json.Marshal(struct {
		Version int             `json:"version"`
		SHA256  string          `json:"sha256"`
		Record  json.RawMessage `json:"record"`
	}{1, hex.EncodeToString(hash[:]), payload})
	if err != nil {
		return fmt.Errorf("encode repair journal envelope: %w", err)
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".crypto-repair-*.tmp")
	if err != nil {
		return fmt.Errorf("create repair journal: %w", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write repair journal: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync repair journal: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close repair journal: %w", err)
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("publish repair journal: %w", err)
	}
	return syncRepairDir(dir)
}

func replayCryptoRepair(ctx context.Context, db cryptoRepairDB, path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read repair journal: %w", err)
	}
	var envelope struct {
		Version int             `json:"version"`
		SHA256  string          `json:"sha256"`
		Record  json.RawMessage `json:"record"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil || envelope.Version != 1 {
		return fmt.Errorf("invalid repair journal; restore backup or investigate before restarting services")
	}
	hash := sha256.Sum256(envelope.Record)
	var record clickhouse.CryptoRepairRecord
	if envelope.SHA256 != hex.EncodeToString(hash[:]) || json.Unmarshal(envelope.Record, &record) != nil ||
		record.RepairID == uuid.Nil || record.DatabaseID == uuid.Nil || record.SBOMID == uuid.Nil || record.Packages.SBOMID != record.SBOMID {
		return fmt.Errorf("invalid repair journal; restore backup or investigate before restarting services")
	}
	if err := db.ApplyCryptoRepair(ctx, record); err != nil {
		return fmt.Errorf("repair %s incomplete; keep services stopped and rerun with the same journal: %w", record.SBOMID, err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove completed repair journal: %w", err)
	}
	if err := syncRepairDir(filepath.Dir(path)); err != nil {
		return err
	}
	log.Printf("Repaired crypto contamination: sbom_id=%s packages=%d licenses=%d vulnerability_groups=%d",
		record.SBOMID, len(record.Packages.PackageNames), len(record.Licenses), len(record.Findings))
	return nil
}

func syncRepairDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open repair journal directory: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync repair journal directory: %w", err)
	}
	return nil
}

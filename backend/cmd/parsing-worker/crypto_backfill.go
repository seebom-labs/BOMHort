package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/docstore"
	s3client "github.com/seebom-labs/bomhort/backend/internal/s3"
	"github.com/seebom-labs/bomhort/backend/internal/sanitize"
	"github.com/seebom-labs/bomhort/backend/internal/sbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type cryptoBackfillDB interface {
	CryptoBackfillCandidates(context.Context, uuid.UUID, uint64, bool) ([]clickhouse.CryptoBackfillCandidate, error)
	QueryStoredDocument(context.Context, string) (*models.StoredDocument, error)
	InsertCrypto(context.Context, uuid.UUID, time.Time, string, string, string, []cbom.Asset, ...cbom.Evidence) error
	CryptoBackfillPackages(context.Context, uuid.UUID) (*models.SBOMPackages, error)
	CryptoBackfillLicenses(context.Context, uuid.UUID) ([]models.LicenseCompliance, error)
	CryptoBackfillVulnerabilities(context.Context, uuid.UUID) ([]clickhouse.CryptoBackfillVulnerability, error)
}

func runCryptoBackfill(ctx context.Context, db cryptoBackfillDB, cfg *config.Config, s3c *s3client.Client, originals docstore.Store, reinspect bool) error {
	var cursor uuid.UUID
	var completed, failed int
	for {
		candidates, err := db.CryptoBackfillCandidates(ctx, cursor, 100, reinspect)
		if err != nil {
			return err
		}
		if len(candidates) == 0 {
			break
		}
		for _, candidate := range candidates {
			cursor = candidate.ID
			if err := backfillCryptoDocument(ctx, db, cfg, s3c, originals, candidate); err != nil {
				log.Printf("ERROR: crypto backfill %s: %v", candidate.ID, err)
				failed++
			} else {
				completed++
			}
		}
		log.Printf("Crypto backfill progress: %d completed, %d failed", completed, failed)
	}
	if failed != 0 {
		return fmt.Errorf("crypto backfill: %d documents failed; retry after resolving errors", failed)
	}
	return nil
}

func backfillCryptoDocument(ctx context.Context, db cryptoBackfillDB, cfg *config.Config, s3c *s3client.Client, originals docstore.Store, candidate clickhouse.CryptoBackfillCandidate) error {
	data, err := verifiedCryptoSource(ctx, db, cfg, s3c, originals, candidate)
	if err != nil {
		return err
	}
	assets, evidence, err := cbom.ExtractDocument(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("extract crypto: %w", err)
	}
	if len(assets) > 0 {
		packages, err := db.CryptoBackfillPackages(ctx, candidate.ID)
		if err != nil {
			return err
		}
		if packages == nil {
			log.Printf("WARNING: crypto backfill %s: package row missing; historical package contamination cannot be assessed", candidate.ID)
		} else {
			matches, missing := auditCryptoPackageRefs(assets, packages.PackageSPDXIDs)
			log.Printf("WARNING: crypto backfill %s: %d asset references also occur in package rows; %d assets lack references. Matches are candidates, not proof; existing rows were not rewritten", candidate.ID, matches, missing)
			if matches > 0 {
				parsed, err := sbom.Parse(bytes.NewReader(data), candidate.Source, candidate.Hash, false)
				if err != nil {
					log.Printf("WARNING: crypto backfill %s: package reconciliation unavailable: %s", candidate.ID, sanitize.LogParam(err.Error()))
				} else if corrected, removed, err := planCryptoPackageRepair(*packages, parsed.Packages, assets); err != nil {
					log.Printf("WARNING: crypto backfill %s: package reconciliation requires manual investigation: %s", candidate.ID, sanitize.LogParam(err.Error()))
				} else if decisions, err := db.CryptoBackfillLicenses(ctx, candidate.ID); err != nil {
					return err
				} else if changes, err := planCryptoLicenseRepair(*packages, removed, decisions); err != nil {
					log.Printf("WARNING: crypto backfill %s: license reconciliation requires manual investigation: %s", candidate.ID, sanitize.LogParam(err.Error()))
				} else {
					findings, err := db.CryptoBackfillVulnerabilities(ctx, candidate.ID)
					if err != nil {
						return err
					}
					impacts, err := planCryptoVulnerabilityRepair(*packages, corrected, removed, findings)
					if err != nil {
						log.Printf("WARNING: crypto backfill %s: vulnerability reconciliation requires manual investigation: %v", candidate.ID, err)
					} else {
						log.Printf("WARNING: crypto backfill %s: %d package entries, %d license aggregates and %d vulnerability PURL/depth groups preliminarily reconciled; crash recovery still requires verification, no repair was performed", candidate.ID, len(removed), len(changes), len(impacts))
					}
				}
			}
		}
	}
	at := time.Now().UTC().Truncate(time.Millisecond)
	if !at.After(candidate.LatestCryptoAt) {
		at = candidate.LatestCryptoAt.Add(time.Millisecond)
	}
	return db.InsertCrypto(ctx, candidate.ID, at, candidate.Cluster, candidate.Namespace, candidate.Project, assets, evidence)
}

func verifiedCryptoSource(ctx context.Context, db cryptoBackfillDB, cfg *config.Config, s3c *s3client.Client, originals docstore.Store, candidate clickhouse.CryptoBackfillCandidate) ([]byte, error) {
	stored, err := db.QueryStoredDocument(ctx, candidate.ID.String())
	if err != nil && !errors.Is(err, clickhouse.ErrDocumentNotStored) {
		return nil, err
	}
	var data []byte
	var expectedSHA string
	if stored != nil {
		expectedSHA = stored.SHA256Hash
		if !validSHA256(expectedSHA) {
			return nil, fmt.Errorf("stored original has no valid SHA-256")
		}
		if originals != nil {
			reader, err := originals.Get(ctx, stored.StorageRef)
			if err == nil {
				data, err = io.ReadAll(reader)
				closeErr := reader.Close()
				if err != nil {
					return nil, fmt.Errorf("read original: %w", err)
				}
				if closeErr != nil {
					return nil, fmt.Errorf("close original: %w", closeErr)
				}
			} else {
				log.Printf("WARNING: crypto backfill %s: original unavailable, checking source: %v", candidate.ID, err)
			}
		}
	}
	if data == nil {
		var reader io.ReadCloser
		if strings.HasPrefix(candidate.Source, "s3://") {
			if s3c == nil {
				return nil, fmt.Errorf("source S3 client is not configured")
			}
			bucket, key, err := s3client.ParseURI(candidate.Source)
			if err != nil {
				return nil, err
			}
			if expectedSHA == "" && !validSHA256(candidate.Hash) {
				reader, err = s3c.GetObjectIfMatch(ctx, bucket, key, candidate.Hash)
			} else {
				reader, err = s3c.GetObject(ctx, bucket, key)
				if expectedSHA == "" {
					expectedSHA = candidate.Hash
				}
			}
			if err != nil {
				return nil, fmt.Errorf("open source: %w", err)
			}
		} else {
			if expectedSHA == "" {
				expectedSHA = candidate.Hash
			}
			path, err := cfg.LocalSBOMPath(candidate.Source)
			if err != nil {
				return nil, fmt.Errorf("resolve source: %w", err)
			}
			reader, err = os.Open(path)
			if err != nil {
				return nil, fmt.Errorf("open source: %w", err)
			}
		}
		data, err = io.ReadAll(reader)
		closeErr := reader.Close()
		if err != nil {
			return nil, fmt.Errorf("read source: %w", err)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close source: %w", closeErr)
		}
	}
	if expectedSHA != "" {
		if !validSHA256(expectedSHA) || !strings.EqualFold(docstore.SHA256Hex(data), expectedSHA) {
			return nil, fmt.Errorf("source does not match stored SHA-256")
		}
	} else if !strings.HasPrefix(candidate.Source, "s3://") || candidate.Hash == "" {
		return nil, fmt.Errorf("no verifiable source hash")
	}
	return data, nil
}

func auditCryptoPackageRefs(assets []cbom.Asset, packageRefs []string) (matches, missing int) {
	packages := make(map[string]bool, len(packageRefs))
	for _, ref := range packageRefs {
		if ref != "" {
			packages[ref] = true
		}
	}
	for _, asset := range assets {
		if asset.Ref == "" {
			missing++
		} else if packages[asset.Ref] {
			matches++
		}
	}
	return matches, missing
}

func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

package main

import (
	"context"
	"log"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/internal/osvsnapshot"
	s3client "github.com/seebom-labs/bomhort/backend/internal/s3"
)

// snapshotRetry is how long a job waits for a usable OSV snapshot before it
// is tried again. The refresher's sync, or an operator provisioning one,
// ends the wait; checking is a file read.
const snapshotRetry = 5 * time.Minute

// vulnBackend is where findings come from: api.osv.dev, or with
// OSV_MODE=local the OSV snapshot (#547), which is never combined with or
// replaced by the API.
type vulnBackend struct {
	remote    *osv.Client
	snapshots *osvsnapshot.Provider
}

func newVulnBackend(cfg *config.Config, s3c *s3client.Client) *vulnBackend {
	if !cfg.LocalOSV() {
		return &vulnBackend{remote: osv.NewClient()}
	}
	var store *osvsnapshot.Location
	if cfg.OSVSnapshotS3Bucket != "" {
		if s3c == nil {
			log.Fatalf("OSV_SNAPSHOT_S3_BUCKET=%s, but the S3 client could not be created", cfg.OSVSnapshotS3Bucket)
		}
		store = osvsnapshot.NewS3Location(s3c, cfg.OSVSnapshotS3Bucket, cfg.OSVSnapshotS3Prefix)
		log.Printf("OSV mode: local, snapshots pulled from %s into %s", store, cfg.OSVSnapshotDir)
	} else {
		log.Printf("OSV mode: local, snapshots read from %s", cfg.OSVSnapshotDir)
	}
	return &vulnBackend{snapshots: osvsnapshot.NewProvider(cfg.OSVSnapshotDir, store)}
}

// vulnScan is one job's view of the backend.
type vulnScan struct {
	src vulnSource
	// strict: every failure fails the scan. The remote API logs and moves on,
	// because the refresher picks up what a failed batch missed; a local
	// snapshot that cannot answer has no such second chance.
	strict bool
	local  *osvsnapshot.Scan
}

// begin pins the source one job is evaluated against. In local mode that is
// one snapshot for the whole job, queries and advisory details alike.
func (b *vulnBackend) begin(ctx context.Context) (*vulnScan, error) {
	if b.snapshots == nil {
		return &vulnScan{src: b.remote}, nil
	}
	s, err := b.snapshots.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &vulnScan{src: s, strict: true, local: s}, nil
}

func (v *vulnScan) close() {
	if v.local != nil {
		v.local.Close()
	}
}

// logCoverage reports the PURLs a local scan could not fully evaluate. They
// are counted in the refresher's coverage too; this line is what ties them
// to one SBOM.
func (v *vulnScan) logCoverage(sourceFile string) {
	if v.local == nil {
		return
	}
	c := v.local.Coverage()
	if c.Complete() {
		return
	}
	log.Printf("  OSV snapshot %s: %d of %d PURLs in %s not fully evaluated (%s)",
		v.local.Snapshot().ID, c.Incomplete, c.Checked, sourceFile, c.Summary())
}

package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/osvsnapshot"
	s3client "github.com/seebom-labs/bomhort/backend/internal/s3"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// osvStatusReader reads the snapshot state; nil in remote mode.
type osvStatusReader func(ctx context.Context) (osvsnapshot.Status, error)

// newOSVStatusReader reads the state the cve-refresher records: from the
// shared snapshot directory, or from the S3 store it publishes to.
func newOSVStatusReader(cfg *config.Config, s3c *s3client.Client) osvStatusReader {
	if !cfg.LocalOSV() {
		return nil
	}
	var store *osvsnapshot.Location
	if cfg.OSVSnapshotS3Bucket != "" {
		if s3c == nil {
			log.Printf("WARNING: OSV_SNAPSHOT_S3_BUCKET=%s, but there is no S3 client: GET /api/v1/osv/status will fail", cfg.OSVSnapshotS3Bucket)
		} else {
			store = osvsnapshot.NewS3Location(s3c, cfg.OSVSnapshotS3Bucket, cfg.OSVSnapshotS3Prefix)
		}
	}
	return func(ctx context.Context) (osvsnapshot.Status, error) {
		if cfg.OSVSnapshotS3Bucket != "" && store == nil {
			return osvsnapshot.Status{}, errNoS3Client
		}
		return osvsnapshot.ReadStatus(ctx, cfg.OSVSnapshotDir, store)
	}
}

var errNoS3Client = errors.New("S3 client not configured")

// osvStatusHandler serves GET /api/v1/osv/status (#547). It is an API
// endpoint behind the normal authentication, not a health probe: /livez and
// /readyz stay independent of advisory freshness.
func osvStatusHandler(mode string, maxAge time.Duration, read osvStatusReader, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if read == nil {
			writeJSON(w, http.StatusOK, dto.OSVStatus{Mode: mode})
			return
		}
		st, err := read(r.Context())
		if err != nil {
			log.Printf("ERROR: OSV snapshot status: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to read the OSV snapshot status")
			return
		}
		writeJSON(w, http.StatusOK, osvStatusDTO(mode, maxAge, st, now()))
	}
}

func osvStatusDTO(mode string, maxAge time.Duration, st osvsnapshot.Status, now time.Time) dto.OSVStatus {
	out := dto.OSVStatus{Mode: mode, MaxAgeSeconds: int64(maxAge / time.Second)}
	if m := st.Snapshot; m != nil {
		info := &dto.OSVSnapshotInfo{ID: m.ID, CreatedAt: m.CreatedAt, Global: m.Global, Ecosystems: m.Ecosystems()}
		for _, f := range m.Files {
			info.Records += f.Records - f.Withdrawn
		}
		out.Snapshot = info
	}
	// Age counts from the last time the exports were confirmed current,
	// which an unchanged check also does, else from the snapshot itself.
	var confirmed time.Time
	if s := st.Sync; s != nil {
		out.Sync = &dto.OSVSyncInfo{
			LastAttemptAt: s.LastAttemptAt,
			LastResult:    s.LastResult,
			LastError:     s.LastError,
			LastSuccessAt: timePtr(s.LastSuccessAt),
			LastUpdatedAt: timePtr(s.LastUpdatedAt),
		}
		confirmed = s.LastSuccessAt
	}
	if confirmed.IsZero() && st.Snapshot != nil {
		confirmed = st.Snapshot.CreatedAt
	}
	if out.Snapshot != nil && !confirmed.IsZero() {
		age := int64(now.Sub(confirmed) / time.Second)
		out.AgeSeconds = &age
		out.Stale = now.Sub(confirmed) > maxAge
	}
	if e := st.Evaluation; e != nil {
		out.Coverage = &dto.OSVCoverageInfo{
			At:                e.At,
			SnapshotID:        e.SnapshotID,
			Checked:           e.Checked,
			Incomplete:        e.Incomplete,
			Reasons:           e.Reasons,
			MissingEcosystems: e.MissingEcosystems,
		}
		if out.Coverage.Reasons == nil {
			out.Coverage.Reasons = map[string]int{}
		}
		if out.Coverage.MissingEcosystems == nil {
			out.Coverage.MissingEcosystems = []string{}
		}
	}

	switch {
	case out.Snapshot == nil:
		out.State = "missing"
	case out.Sync != nil && out.Sync.LastResult == osvsnapshot.OutcomeFailed:
		out.State = "sync_failed"
	case out.Stale:
		out.State = "stale"
	case out.Coverage != nil && out.Coverage.Incomplete > 0:
		out.State = "incomplete"
	default:
		out.State = "ok"
	}
	return out
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

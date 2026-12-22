package kev

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"
)

// MaxFeedBytes caps a downloaded KEV feed. The CISA JSON file is ~1 MB today;
// 32 MiB leaves wide headroom while protecting against unexpected responses.
const MaxFeedBytes = 32 << 20

// ErrTooLarge is returned when a KEV feed exceeds MaxFeedBytes.
var ErrTooLarge = errors.New("KEV feed exceeds size limit")

// MinPopulatedEntries is the stored-catalogue size above which SyncCISA refuses
// a feed that shrinks the catalogue by more than 50% (e.g. a truncated or
// single-entry error mirror replacing a full ~1,800-entry CISA catalogue).
const MinPopulatedEntries uint64 = 50

// ErrUnexpectedShrink is returned when a new KEV feed would shrink a populated
// catalogue by more than 50%.
var ErrUnexpectedShrink = errors.New("KEV feed shrank unexpectedly")

// Fetcher opens a KEV feed document by URL.
type Fetcher func(ctx context.Context, rawURL string) (io.ReadCloser, error)

// HTTPFetcher fetches https:// URLs with client and reads file:// URLs from
// disk for air-gapped mirrors. Plain http:// URLs and redirects away from
// https:// are refused so a feed cannot be altered in transit.
func HTTPFetcher(client *http.Client) Fetcher {
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("KEV download: refusing redirect to %s://", req.URL.Scheme)
		}
		if len(via) >= 10 {
			return errors.New("KEV download: too many redirects")
		}
		return nil
	}
	client = &c
	return func(ctx context.Context, rawURL string) (io.ReadCloser, error) {
		u, err := url.Parse(rawURL)
		if err != nil {
			return nil, fmt.Errorf("invalid KEV feed URL: %w", err)
		}
		switch u.Scheme {
		case "file":
			f, err := os.Open(u.Path)
			if err != nil {
				return nil, err
			}
			return capped(f), nil
		case "https":
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("User-Agent", "BOMHort-cve-refresher")
			req.Header.Set("Accept", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				return nil, err
			}
			if resp.StatusCode != http.StatusOK {
				resp.Body.Close()
				return nil, fmt.Errorf("KEV download: HTTP %d", resp.StatusCode)
			}
			return capped(resp.Body), nil
		default:
			return nil, fmt.Errorf("unsupported KEV feed URL scheme %q (want https or file)", u.Scheme)
		}
	}
}

type cappedReader struct {
	r    io.ReadCloser
	left int64
}

func capped(r io.ReadCloser) io.ReadCloser { return &cappedReader{r: r, left: MaxFeedBytes} }

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		if n, _ := c.r.Read(one[:]); n > 0 {
			return 0, ErrTooLarge
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

func (c *cappedReader) Close() error { return c.r.Close() }

// Row is one persisted kev_catalog row.
type Row struct {
	Entry
	CatalogVersion string
	DateReleased   string
	FetchedAt      time.Time
}

// SnapshotMeta identifies the latest stored snapshot for a KEV source.
type SnapshotMeta struct {
	CatalogVersion string
	DateReleased   string
	EntryCount     uint64
	LastSuccessAt  time.Time
}

// SyncResult values persisted in kev_sync_status.status.
const (
	SyncResultLoaded    = "loaded"
	SyncResultUnchanged = "unchanged"
	SyncResultFailed    = "failed"
	SyncResultSkipped   = "skipped"
)

// SyncStatus records the outcome of one KEV sync attempt for a source.
type SyncStatus struct {
	Source         string
	Status         string
	CatalogVersion string
	DateReleased   string
	EntryCount     uint64
	LastAttemptAt  time.Time
	LastSuccessAt  time.Time
	LastError      string
}

// Store persists KEV catalogue snapshots and sync status.
type Store interface {
	LatestKEVMeta(ctx context.Context, source string) (SnapshotMeta, error)
	InsertKEVEntries(ctx context.Context, rows []Row) error
	RecordKEVSyncStatus(ctx context.Context, status SyncStatus) error
}

// Result reports the outcome of a KEV sync.
type Result struct {
	Source         string
	CatalogVersion string
	DateReleased   string
	Entries        int
	Skipped        bool
}

const maxErrorRunes = 500

// SanitizeSyncError removes URLs and query tokens from err and caps length so
// mirror credentials cannot leak into logs, kev_sync_status, or /api/v1/kev/status.
func SanitizeSyncError(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		msg := fmt.Sprintf("%s: %v", ue.Op, ue.Err)
		if r := []rune(msg); len(r) > maxErrorRunes {
			return string(r[:maxErrorRunes])
		}
		return msg
	}
	msg := err.Error()
	if r := []rune(msg); len(r) > maxErrorRunes {
		return string(r[:maxErrorRunes])
	}
	return msg
}

// RecordSkipped persists a skipped sync status for source while keeping any
// previously loaded snapshot metadata intact.
func RecordSkipped(ctx context.Context, store Store, source string, now time.Time) error {
	now = now.UTC().Truncate(time.Second)
	prev, err := store.LatestKEVMeta(ctx, source)
	if err != nil {
		return fmt.Errorf("load latest metadata: %w", err)
	}
	return store.RecordKEVSyncStatus(ctx, SyncStatus{
		Source:         source,
		Status:         SyncResultSkipped,
		CatalogVersion: prev.CatalogVersion,
		DateReleased:   prev.DateReleased,
		EntryCount:     prev.EntryCount,
		LastAttemptAt:  now,
		LastSuccessAt:  prev.LastSuccessAt,
	})
}

// SyncCISA fetches, parses, and inserts the CISA KEV catalogue unless both
// catalogVersion and dateReleased match the latest stored snapshot, and records
// the sync status in kev_sync_status.
func SyncCISA(ctx context.Context, store Store, fetch Fetcher, feedURL string, now time.Time) (Result, error) {
	now = now.UTC().Truncate(time.Second)

	prev, err := store.LatestKEVMeta(ctx, SourceCISA)
	if err != nil {
		return Result{Source: SourceCISA}, fmt.Errorf("load latest metadata: %w", err)
	}

	recordFailure := func(cause error) {
		_ = store.RecordKEVSyncStatus(ctx, SyncStatus{
			Source:         SourceCISA,
			Status:         SyncResultFailed,
			CatalogVersion: prev.CatalogVersion,
			DateReleased:   prev.DateReleased,
			EntryCount:     prev.EntryCount,
			LastAttemptAt:  now,
			LastSuccessAt:  prev.LastSuccessAt,
			LastError:      SanitizeSyncError(cause),
		})
	}

	body, err := fetch(ctx, feedURL)
	if err != nil {
		wrapped := fmt.Errorf("fetch: %w", err)
		recordFailure(wrapped)
		return Result{Source: SourceCISA}, wrapped
	}
	cat, err := ParseCISA(body)
	body.Close()
	if err != nil {
		wrapped := fmt.Errorf("parse: %w", err)
		recordFailure(wrapped)
		return Result{Source: SourceCISA}, wrapped
	}

	if cat.CatalogVersion != "" &&
		prev.CatalogVersion == cat.CatalogVersion &&
		prev.DateReleased == cat.DateReleased {
		if err := store.RecordKEVSyncStatus(ctx, SyncStatus{
			Source:         SourceCISA,
			Status:         SyncResultUnchanged,
			CatalogVersion: cat.CatalogVersion,
			DateReleased:   cat.DateReleased,
			EntryCount:     uint64(len(cat.Entries)),
			LastAttemptAt:  now,
			LastSuccessAt:  now,
		}); err != nil {
			return Result{Source: SourceCISA}, fmt.Errorf("record status: %w", err)
		}
		return Result{
			Source:         SourceCISA,
			CatalogVersion: cat.CatalogVersion,
			DateReleased:   cat.DateReleased,
			Entries:        len(cat.Entries),
			Skipped:        true,
		}, nil
	}

	if prev.EntryCount >= MinPopulatedEntries && uint64(len(cat.Entries))*2 < prev.EntryCount {
		wrapped := fmt.Errorf("%w: entry count dropped from %d to %d (>50%% shrink)", ErrUnexpectedShrink, prev.EntryCount, len(cat.Entries))
		recordFailure(wrapped)
		return Result{Source: SourceCISA}, wrapped
	}

	rows := BuildRows(cat, now)
	if err := store.InsertKEVEntries(ctx, rows); err != nil {
		wrapped := fmt.Errorf("insert: %w", err)
		recordFailure(wrapped)
		return Result{Source: SourceCISA}, wrapped
	}
	if err := store.RecordKEVSyncStatus(ctx, SyncStatus{
		Source:         SourceCISA,
		Status:         SyncResultLoaded,
		CatalogVersion: cat.CatalogVersion,
		DateReleased:   cat.DateReleased,
		EntryCount:     uint64(len(rows)),
		LastAttemptAt:  now,
		LastSuccessAt:  now,
	}); err != nil {
		return Result{Source: SourceCISA}, fmt.Errorf("record status: %w", err)
	}
	return Result{
		Source:         SourceCISA,
		CatalogVersion: cat.CatalogVersion,
		DateReleased:   cat.DateReleased,
		Entries:        len(rows),
	}, nil
}

// BuildRows stamps every entry in cat with cat's metadata and fetchedAt.
func BuildRows(cat *Catalog, fetchedAt time.Time) []Row {
	rows := make([]Row, len(cat.Entries))
	for i, e := range cat.Entries {
		rows[i] = Row{
			Entry:          e,
			CatalogVersion: cat.CatalogVersion,
			DateReleased:   cat.DateReleased,
			FetchedAt:      fetchedAt,
		}
	}
	return rows
}

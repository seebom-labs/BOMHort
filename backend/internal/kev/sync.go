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
}

// Store persists KEV catalogue snapshots.
type Store interface {
	LatestKEVMeta(ctx context.Context, source string) (SnapshotMeta, error)
	InsertKEVEntries(ctx context.Context, rows []Row) error
}

// Result reports the outcome of a KEV sync.
type Result struct {
	Source         string
	CatalogVersion string
	DateReleased   string
	Entries        int
	Skipped        bool
}

// SyncCISA fetches, parses, and inserts the CISA KEV catalogue unless both
// catalogVersion and dateReleased match the latest stored snapshot.
func SyncCISA(ctx context.Context, store Store, fetch Fetcher, feedURL string, now time.Time) (Result, error) {
	now = now.UTC().Truncate(time.Second)

	body, err := fetch(ctx, feedURL)
	if err != nil {
		return Result{Source: SourceCISA}, fmt.Errorf("fetch: %w", err)
	}
	cat, err := ParseCISA(body)
	body.Close()
	if err != nil {
		return Result{Source: SourceCISA}, fmt.Errorf("parse: %w", err)
	}

	prev, err := store.LatestKEVMeta(ctx, SourceCISA)
	if err != nil {
		return Result{Source: SourceCISA}, fmt.Errorf("load latest metadata: %w", err)
	}
	if cat.CatalogVersion != "" &&
		prev.CatalogVersion == cat.CatalogVersion &&
		prev.DateReleased == cat.DateReleased {
		return Result{
			Source:         SourceCISA,
			CatalogVersion: cat.CatalogVersion,
			DateReleased:   cat.DateReleased,
			Entries:        len(cat.Entries),
			Skipped:        true,
		}, nil
	}

	rows := BuildRows(cat, now)
	if err := store.InsertKEVEntries(ctx, rows); err != nil {
		return Result{Source: SourceCISA}, fmt.Errorf("insert: %w", err)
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

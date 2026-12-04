package cvelist

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/goccy/go-json"
)

const (
	// DefaultSourceURL is the GitHub latest-release endpoint for CVEProject/cvelistV5.
	DefaultSourceURL = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"

	// MaxArchiveBytes caps a downloaded cvelistV5 archive at 2 GiB.
	MaxArchiveBytes = 2 << 30

	batchSize = 2000
)

// ErrTooLarge is returned when a downloaded archive exceeds MaxArchiveBytes.
var ErrTooLarge = errors.New("cvelist archive exceeds size limit")

// Store persists projected CVE records.
type Store interface {
	LatestCVEModified(ctx context.Context) (time.Time, error)
	InsertCVERecords(ctx context.Context, records []Record) error
}

// SyncResult summarises one cvelistV5 sync run.
type SyncResult struct {
	Records int
	Mode    string // "full", "delta", or "noop"
}

type deltaLogEntry struct {
	FetchTime string         `json:"fetchTime"`
	New       []deltaCVEItem `json:"new"`
	Updated   []deltaCVEItem `json:"updated"`
}

type deltaCVEItem struct {
	CVEID       string `json:"cveId"`
	DateUpdated string `json:"dateUpdated"`
	GithubLink  string `json:"githubLink"`
}

type githubRelease struct {
	Assets []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// Sync refreshes cve_records from source (a local mirror dir/zip via file://
// or path, an https:// zip/deltaLog.json URL, or empty for DefaultSourceURL).
func Sync(ctx context.Context, store Store, client *http.Client, source string) (SyncResult, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	client = safeHTTPClient(client)

	if strings.TrimSpace(source) == "" {
		source = DefaultSourceURL
	}

	latest, err := store.LatestCVEModified(ctx)
	if err != nil {
		return SyncResult{}, fmt.Errorf("check latest cve modified: %w", err)
	}

	localPath, isRemote, err := parseSource(source)
	if err != nil {
		return SyncResult{}, err
	}

	if !isRemote {
		return syncLocal(ctx, store, localPath, latest)
	}
	return syncRemote(ctx, store, client, source, latest)
}

func safeHTTPClient(client *http.Client) *http.Client {
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("cvelist download: refusing redirect to %s://", req.URL.Scheme)
		}
		if len(via) >= 10 {
			return errors.New("cvelist download: too many redirects")
		}
		return nil
	}
	return &c
}

func parseSource(source string) (localPath string, isRemote bool, err error) {
	if strings.HasPrefix(source, "/") || strings.HasPrefix(source, "./") || strings.HasPrefix(source, "../") {
		return source, false, nil
	}
	u, err := url.Parse(source)
	if err != nil {
		return "", false, fmt.Errorf("invalid CVELIST_SOURCE %q: %w", source, err)
	}
	switch u.Scheme {
	case "file":
		return u.Path, false, nil
	case "https":
		return "", true, nil
	default:
		return "", false, fmt.Errorf("unsupported CVELIST_SOURCE scheme %q (want https or file)", u.Scheme)
	}
}

func syncLocal(ctx context.Context, store Store, path string, latest time.Time) (SyncResult, error) {
	info, err := os.Stat(path)
	if err != nil {
		return SyncResult{}, fmt.Errorf("stat local cvelist source: %w", err)
	}
	if !info.IsDir() {
		return syncZipFile(ctx, store, path, "full")
	}

	if !latest.IsZero() {
		if res, ok, err := tryLocalDelta(ctx, store, path, latest); err != nil {
			return SyncResult{}, err
		} else if ok {
			return res, nil
		}
	}

	return syncLocalWalk(ctx, store, path)
}

func tryLocalDelta(ctx context.Context, store Store, dir string, latest time.Time) (SyncResult, bool, error) {
	var deltaPath string
	for _, candidate := range []string{
		filepath.Join(dir, "cves", "deltaLog.json"),
		filepath.Join(dir, "deltaLog.json"),
	} {
		if _, err := os.Stat(candidate); err == nil {
			deltaPath = candidate
			break
		}
	}
	if deltaPath == "" {
		return SyncResult{}, false, nil
	}

	f, err := os.Open(deltaPath)
	if err != nil {
		return SyncResult{}, false, err
	}
	defer f.Close()

	var entries []deltaLogEntry
	if err := json.NewDecoder(f).Decode(&entries); err != nil {
		return SyncResult{}, false, fmt.Errorf("decode deltaLog.json: %w", err)
	}
	if len(entries) == 0 {
		return SyncResult{Mode: "noop"}, true, nil
	}

	// If the oldest delta entry is more than 2 hours newer than our watermark,
	// we may have missed intermediate changes; fall back to a full directory walk.
	oldest := parseTimestamp(entries[len(entries)-1].FetchTime)
	if oldest.IsZero() || oldest.After(latest.Add(2*time.Hour)) {
		return SyncResult{}, false, nil
	}

	seen := make(map[string]struct{})
	var changed []string
	for _, e := range entries {
		ft := parseTimestamp(e.FetchTime)
		for _, item := range append(e.New, e.Updated...) {
			du := parseTimestamp(item.DateUpdated)
			if !du.IsZero() {
				if !du.After(latest) {
					continue
				}
			} else if ft.IsZero() || !ft.After(latest) {
				continue
			}
			id := strings.ToUpper(strings.TrimSpace(item.CVEID))
			if id == "" {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			changed = append(changed, id)
		}
	}
	if len(changed) == 0 {
		return SyncResult{Mode: "noop"}, true, nil
	}

	cvesRoot := filepath.Dir(deltaPath)
	b := &batchWriter{ctx: ctx, store: store}
	for _, id := range changed {
		p := cveFilePath(cvesRoot, id)
		if p == "" {
			continue
		}
		rec, ok, err := readCVEFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return SyncResult{}, false, err
		}
		if ok {
			if err := b.add(rec); err != nil {
				return SyncResult{}, false, err
			}
		}
	}
	if err := b.flush(); err != nil {
		return SyncResult{}, false, err
	}
	return SyncResult{Records: b.total, Mode: "delta"}, true, nil
}

func cveFilePath(cvesRoot, cveID string) string {
	parts := strings.Split(cveID, "-")
	if len(parts) != 3 || len(parts[2]) < 3 {
		return ""
	}
	year := parts[1]
	num := parts[2]
	bucket := "0xxx"
	if len(num) > 3 {
		bucket = num[:len(num)-3] + "xxx"
	}
	return filepath.Join(cvesRoot, year, bucket, cveID+".json")
}

func syncLocalWalk(ctx context.Context, store Store, dir string) (SyncResult, error) {
	b := &batchWriter{ctx: ctx, store: store}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && path != dir {
				return filepath.SkipDir
			}
			return nil
		}
		if !isCVEJSONName(d.Name()) {
			return nil
		}
		rec, ok, err := readCVEFile(path)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		if ok {
			return b.add(rec)
		}
		return nil
	})
	if err != nil {
		return SyncResult{}, err
	}
	if err := b.flush(); err != nil {
		return SyncResult{}, err
	}
	return SyncResult{Records: b.total, Mode: "full"}, nil
}

func syncRemote(ctx context.Context, store Store, client *http.Client, source string, latest time.Time) (SyncResult, error) {
	if strings.HasSuffix(strings.ToLower(source), ".zip") {
		return downloadAndSyncZip(ctx, store, client, source, "full")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return SyncResult{}, err
	}
	req.Header.Set("User-Agent", "BOMHort-cve-refresher")
	resp, err := client.Do(req)
	if err != nil {
		return SyncResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return SyncResult{}, fmt.Errorf("cvelist release lookup: HTTP %d", resp.StatusCode)
	}

	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel); err != nil {
		return SyncResult{}, fmt.Errorf("decode release metadata: %w", err)
	}

	var allURL, deltaURL string
	for _, a := range rel.Assets {
		lower := strings.ToLower(a.Name)
		if strings.Contains(lower, "all_cves") && strings.HasSuffix(lower, ".zip") {
			allURL = a.BrowserDownloadURL
		} else if strings.Contains(lower, "delta_cves") && strings.HasSuffix(lower, ".zip") {
			deltaURL = a.BrowserDownloadURL
		}
	}

	useDelta := shouldUseDelta(latest, time.Now(), deltaURL)
	if useDelta {
		return downloadAndSyncZip(ctx, store, client, deltaURL, "delta")
	}
	if allURL == "" {
		return SyncResult{}, errors.New("cvelist release has no all_CVEs zip asset")
	}
	return downloadAndSyncZip(ctx, store, client, allURL, "full")
}

// shouldUseDelta reports whether the midnight delta archive covers every
// change since latest. cvelistV5 delta zips only contain updates since 00:00Z,
// so any sync from before today's UTC midnight must fall back to the full zip.
func shouldUseDelta(latest, now time.Time, deltaURL string) bool {
	if latest.IsZero() || deltaURL == "" {
		return false
	}
	latestUTC := latest.UTC()
	nowUTC := now.UTC()
	midnightUTC := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	return !latestUTC.Before(midnightUTC) && !latestUTC.After(nowUTC)
}

func downloadAndSyncZip(ctx context.Context, store Store, client *http.Client, rawURL, mode string) (SyncResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return SyncResult{}, err
	}
	req.Header.Set("User-Agent", "BOMHort-cve-refresher")
	resp, err := client.Do(req)
	if err != nil {
		return SyncResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return SyncResult{}, fmt.Errorf("cvelist archive download: HTTP %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp("", "cvelist-*.zip")
	if err != nil {
		return SyncResult{}, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	limited := &io.LimitedReader{R: resp.Body, N: MaxArchiveBytes + 1}
	n, err := io.Copy(tmp, limited)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return SyncResult{}, err
	}
	if n > MaxArchiveBytes {
		return SyncResult{}, ErrTooLarge
	}

	return syncZipFile(ctx, store, tmpPath, mode)
}

func syncZipFile(ctx context.Context, store Store, zipPath, mode string) (SyncResult, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return SyncResult{}, fmt.Errorf("open zip %s: %w", zipPath, err)
	}
	defer zr.Close()

	b := &batchWriter{ctx: ctx, store: store}
	if err := walkZip(ctx, &zr.Reader, b, 0); err != nil {
		return SyncResult{}, err
	}
	if err := b.flush(); err != nil {
		return SyncResult{}, err
	}
	return SyncResult{Records: b.total, Mode: mode}, nil
}

func walkZip(ctx context.Context, zr *zip.Reader, b *batchWriter, depth int) error {
	for _, f := range zr.File {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if f.FileInfo().IsDir() {
			continue
		}
		name := filepath.Base(f.Name)
		// CVEProject/cvelistV5 midnight bundles wrap an inner .zip inside .zip.zip.
		if depth == 0 && strings.HasSuffix(strings.ToLower(name), ".zip") {
			if err := processNestedZip(ctx, f, b); err != nil {
				return err
			}
			continue
		}
		if !isCVEJSONName(name) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		rec, ok, err := ParseRecord(rc)
		rc.Close()
		if err != nil {
			return fmt.Errorf("parse zip entry %s: %w", f.Name, err)
		}
		if ok {
			if err := b.add(rec); err != nil {
				return err
			}
		}
	}
	return nil
}

func processNestedZip(ctx context.Context, f *zip.File, b *batchWriter) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	tmp, err := os.CreateTemp("", "cvelist-inner-*.zip")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	limited := &io.LimitedReader{R: rc, N: MaxArchiveBytes + 1}
	n, err := io.Copy(tmp, limited)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if n > MaxArchiveBytes {
		return ErrTooLarge
	}

	inner, err := zip.OpenReader(tmpPath)
	if err != nil {
		return err
	}
	defer inner.Close()
	return walkZip(ctx, &inner.Reader, b, 1)
}

func readCVEFile(path string) (Record, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return Record{}, false, err
	}
	defer f.Close()
	return ParseRecord(f)
}

func isCVEJSONName(name string) bool {
	return strings.HasPrefix(name, "CVE-") && strings.HasSuffix(name, ".json")
}

type batchWriter struct {
	ctx   context.Context
	store Store
	buf   []Record
	total int
}

func (b *batchWriter) add(rec Record) error {
	b.buf = append(b.buf, rec)
	b.total++
	if len(b.buf) >= batchSize {
		return b.flush()
	}
	return nil
}

func (b *batchWriter) flush() error {
	if len(b.buf) == 0 {
		return nil
	}
	if err := b.store.InsertCVERecords(b.ctx, b.buf); err != nil {
		return err
	}
	b.buf = b.buf[:0]
	return nil
}

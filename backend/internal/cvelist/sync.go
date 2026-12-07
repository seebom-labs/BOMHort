package cvelist

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	json "github.com/goccy/go-json"
)

const (
	// DefaultSource is the upstream CVE List v5 repository.
	DefaultSource = "https://github.com/CVEProject/cvelistV5"

	defaultBatchSize = 2000
	defaultWorkers   = 8
	deltaOverlap     = 2 * time.Hour

	maxRecordBytes   = 4 << 20    // 4 MiB per CVE record
	maxDeltaLogBytes = 64 << 20   // 64 MiB for deltaLog.json
	maxArchiveBytes  = 1500 << 20 // 1.5 GiB archive cap (stays below 2 GB disk limit)
	maxPageBytes     = 4 << 20    // 4 MiB for release HTML pages
)

// Stats reports the current state of stored cve_records.
type Stats struct {
	Count       uint64
	MaxModified time.Time
}

// Store persists parsed cvelistV5 records.
type Store interface {
	CVERecordStats(ctx context.Context) (Stats, error)
	InsertCVERecords(ctx context.Context, records []Record) error
}

// SyncOptions configures a cvelistV5 sync pass.
type SyncOptions struct {
	Source     string
	HTTPClient *http.Client
	BatchSize  int
	Workers    int
	Now        func() time.Time
}

// SyncResult reports the outcome of Sync.
type SyncResult struct {
	Mode    string // "delta" or "full"
	Fetched int
	Failed  int
	Elapsed time.Duration
}

type deltaBlock struct {
	FetchTime string       `json:"fetchTime"`
	New       []deltaEntry `json:"new"`
	Updated   []deltaEntry `json:"updated"`
}

type deltaEntry struct {
	CVEID       string `json:"cveId"`
	DateUpdated string `json:"dateUpdated"`
}

// ValidateSource validates CVELIST_SOURCE. An empty source resolves to
// DefaultSource; otherwise only https:// and file:// schemes are allowed so an
// active attacker cannot tamper with CVSS/SSVC/PURL records over plain HTTP.
func ValidateSource(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultSource, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid CVELIST_SOURCE: %w", err)
	}
	switch u.Scheme {
	case "https", "file":
		return raw, nil
	default:
		return "", fmt.Errorf("invalid CVELIST_SOURCE scheme %q (want https or file)", u.Scheme)
	}
}

// Sync brings store up to date with opts.Source.
//
// When store already contains records within deltaLog.json's history window,
// only CVEs added or updated since MaxModified (with a 2h overlap) are fetched.
// Otherwise it falls back to a streaming full import from the release archive
// or mirrored local directory.
func Sync(ctx context.Context, store Store, opts SyncOptions) (SyncResult, error) {
	start := time.Now()
	srcURL, err := ValidateSource(opts.Source)
	if err != nil {
		return SyncResult{}, err
	}
	batchSize := opts.BatchSize
	if batchSize <= 0 {
		batchSize = defaultBatchSize
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	httpClient := safeHTTPClient(opts.HTTPClient)

	u, _ := url.Parse(srcURL)
	var res SyncResult
	switch u.Scheme {
	case "file":
		res, err = syncFile(ctx, store, fileURLToPath(u), batchSize, workers, nowFn)
	case "https":
		res, err = syncHTTPS(ctx, store, httpClient, u, batchSize, workers, nowFn)
	default:
		err = fmt.Errorf("unsupported CVELIST_SOURCE scheme %q", u.Scheme)
	}
	res.Elapsed = time.Since(start)
	return res, err
}

func safeHTTPClient(base *http.Client) *http.Client {
	var c http.Client
	if base != nil {
		c = *base
	} else {
		c = http.Client{Timeout: 10 * time.Minute}
	}
	prevRedirect := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("cvelist: refusing redirect to %s://", req.URL.Scheme)
		}
		if len(via) >= 10 {
			return errors.New("cvelist: too many redirects")
		}
		if prevRedirect != nil {
			return prevRedirect(req, via)
		}
		return nil
	}
	return &c
}

func fileURLToPath(u *url.URL) string {
	p := u.Path
	// Handle Windows file:///C:/... URLs where u.Path starts with "/C:/".
	if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
		p = p[1:]
	}
	return filepath.FromSlash(p)
}

func syncFile(ctx context.Context, store Store, localPath string, batchSize, workers int, nowFn func() time.Time) (SyncResult, error) {
	info, err := os.Stat(localPath)
	if err != nil {
		return SyncResult{}, fmt.Errorf("stat local cvelist source %s: %w", localPath, err)
	}
	if !info.IsDir() {
		return importZipArchive(ctx, store, localPath, batchSize, nowFn)
	}

	stats, err := store.CVERecordStats(ctx)
	if err != nil {
		return SyncResult{}, fmt.Errorf("query cve_records stats: %w", err)
	}

	deltaPath := filepath.Join(localPath, "cves", "deltaLog.json")
	if stats.Count > 0 && !stats.MaxModified.IsZero() {
		if raw, err := os.ReadFile(deltaPath); err == nil {
			if todo, useDelta := pendingDeltaCVEs(raw, stats.MaxModified); useDelta {
				return fetchDeltaCVEs(ctx, store, todo, workers, batchSize, nowFn, func(_ context.Context, cveID string) ([]byte, error) {
					rel, ok := CVEPath(cveID)
					if !ok {
						return nil, fmt.Errorf("invalid cve id %q", cveID)
					}
					return readLimitedFile(filepath.Join(localPath, filepath.FromSlash(rel)), maxRecordBytes)
				})
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return SyncResult{}, fmt.Errorf("read %s: %w", deltaPath, err)
		}
	}

	cvesDir := filepath.Join(localPath, "cves")
	if _, err := os.Stat(cvesDir); err != nil {
		cvesDir = localPath
	}
	return importLocalDir(ctx, store, cvesDir, batchSize, workers, nowFn)
}

func importLocalDir(ctx context.Context, store Store, root string, batchSize, workers int, nowFn func() time.Time) (SyncResult, error) {
	res := SyncResult{Mode: "full"}
	paths := make(chan string, batchSize)
	walkErrCh := make(chan error, 1)

	go func() {
		defer close(paths)
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if d.IsDir() {
				return nil
			}
			name := d.Name()
			if strings.HasPrefix(name, "CVE-") && strings.HasSuffix(name, ".json") {
				select {
				case paths <- p:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		})
		walkErrCh <- err
	}()

	type parsedItem struct {
		rec Record
		err error
	}
	out := make(chan parsedItem, batchSize)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range paths {
				raw, err := readLimitedFile(p, maxRecordBytes)
				if err != nil {
					out <- parsedItem{err: fmt.Errorf("%s: %w", filepath.Base(p), err)}
					continue
				}
				rec, err := ParseRecord(raw)
				if err != nil {
					out <- parsedItem{err: fmt.Errorf("%s: %w", filepath.Base(p), err)}
					continue
				}
				if rec.Modified.IsZero() {
					rec.Modified = nowFn().UTC()
				}
				out <- parsedItem{rec: rec}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(out)
	}()

	batch := make([]Record, 0, batchSize)
	for item := range out {
		if item.err != nil {
			res.Failed++
			if res.Failed <= 5 {
				log.Printf("  WARNING: cvelist parse: %v", item.err)
			}
			continue
		}
		batch = append(batch, item.rec)
		if len(batch) >= batchSize {
			if err := store.InsertCVERecords(ctx, batch); err != nil {
				return res, err
			}
			res.Fetched += len(batch)
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		if err := store.InsertCVERecords(ctx, batch); err != nil {
			return res, err
		}
		res.Fetched += len(batch)
	}
	if werr := <-walkErrCh; werr != nil {
		return res, werr
	}
	return res, nil
}

func syncHTTPS(ctx context.Context, store Store, client *http.Client, u *url.URL, batchSize, workers int, nowFn func() time.Time) (SyncResult, error) {
	lowerPath := strings.ToLower(u.Path)
	if strings.HasSuffix(lowerPath, ".zip") {
		tmp, err := downloadTempArchive(ctx, client, u.String())
		if err != nil {
			return SyncResult{Mode: "full"}, err
		}
		defer os.Remove(tmp)
		return importZipArchive(ctx, store, tmp, batchSize, nowFn)
	}

	rawBase, releaseBase := resolveHTTPSBases(u)
	stats, err := store.CVERecordStats(ctx)
	if err != nil {
		return SyncResult{}, fmt.Errorf("query cve_records stats: %w", err)
	}

	if stats.Count > 0 && !stats.MaxModified.IsZero() {
		deltaURL := rawBase + "/cves/deltaLog.json"
		raw, err := httpGetLimited(ctx, client, deltaURL, maxDeltaLogBytes)
		if err == nil {
			if todo, useDelta := pendingDeltaCVEs(raw, stats.MaxModified); useDelta {
				return fetchDeltaCVEs(ctx, store, todo, workers, batchSize, nowFn, func(ctx context.Context, cveID string) ([]byte, error) {
					rel, ok := CVEPath(cveID)
					if !ok {
						return nil, fmt.Errorf("invalid cve id %q", cveID)
					}
					return httpGetLimited(ctx, client, rawBase+"/"+rel, maxRecordBytes)
				})
			}
		} else {
			log.Printf("  WARNING: cvelist deltaLog fetch failed (%v), attempting full archive", err)
		}
	}

	archiveURL, err := resolveLatestZipURL(ctx, client, releaseBase)
	if err != nil {
		return SyncResult{Mode: "full"}, err
	}
	tmp, err := downloadTempArchive(ctx, client, archiveURL)
	if err != nil {
		return SyncResult{Mode: "full"}, err
	}
	defer os.Remove(tmp)
	return importZipArchive(ctx, store, tmp, batchSize, nowFn)
}

// resolveHTTPSBases derives the raw file base and release discovery URL from u.
// For github.com/CVEProject/cvelistV5 (default), raw files live on
// raw.githubusercontent.com/<owner>/<repo>/main so no API quota is consumed.
func resolveHTTPSBases(u *url.URL) (rawBase string, releaseBase string) {
	clean := *u
	clean.RawQuery, clean.Fragment = "", ""
	p := strings.TrimSuffix(strings.TrimRight(clean.Path, "/"), ".git")
	clean.Path = p

	if strings.EqualFold(clean.Host, "github.com") {
		repo := strings.TrimPrefix(p, "/")
		return "https://raw.githubusercontent.com/" + repo + "/main", clean.String()
	}
	base := strings.TrimRight(clean.String(), "/")
	return base, base
}

var downloadHrefRe = regexp.MustCompile(`href="([^"]*/releases/download/[^"]+)"`)

func resolveLatestZipURL(ctx context.Context, client *http.Client, releaseBase string) (string, error) {
	latestURL := releaseBase + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "BOMHort-cve-refresher")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("resolve latest cvelist release: %w", err)
	}
	finalURL := resp.Request.URL
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes))
	resp.Body.Close()
	if readErr != nil {
		return "", fmt.Errorf("read latest release page: %w", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("resolve latest cvelist release: HTTP %d", resp.StatusCode)
	}

	// GitHub lazy-loads release assets in /releases/expanded_assets/<tag>.
	pageURL := finalURL
	if strings.Contains(finalURL.Path, "/releases/tag/") {
		expURL := *finalURL
		expURL.Path = strings.Replace(finalURL.Path, "/releases/tag/", "/releases/expanded_assets/", 1)
		if expBytes, err := httpGetLimited(ctx, client, expURL.String(), maxPageBytes); err == nil {
			bodyBytes = expBytes
			pageURL = &expURL
		}
	}

	for _, m := range downloadHrefRe.FindAllStringSubmatch(string(bodyBytes), -1) {
		href := m[1]
		if !strings.Contains(href, "all_CVEs_at_midnight") || !strings.HasSuffix(strings.ToLower(href), ".zip") {
			continue
		}
		ref, err := url.Parse(href)
		if err != nil {
			continue
		}
		resolved := pageURL.ResolveReference(ref)
		if resolved.Scheme != "https" {
			continue
		}
		return resolved.String(), nil
	}
	return "", fmt.Errorf("no midnight CVE archive link found at %s", redactURL(releaseBase))
}

func pendingDeltaCVEs(raw []byte, maxModified time.Time) ([]string, bool) {
	var blocks []deltaBlock
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return nil, false
	}
	if len(blocks) == 0 {
		return nil, true
	}

	var oldestFetch time.Time
	since := maxModified.Add(-deltaOverlap)
	seen := make(map[string]struct{})
	var todo []string

	addEntry := func(e deltaEntry, blockTime time.Time) {
		cveID, ok := NormalizeCVE(e.CVEID)
		if !ok {
			return
		}
		ts, ok := parseTime(e.DateUpdated)
		if !ok {
			ts = blockTime
		}
		if !ts.IsZero() && ts.Before(since) && (blockTime.IsZero() || blockTime.Before(since)) {
			return
		}
		if _, dup := seen[cveID]; dup {
			return
		}
		seen[cveID] = struct{}{}
		todo = append(todo, cveID)
	}

	for _, b := range blocks {
		bt, ok := parseTime(b.FetchTime)
		if ok && (oldestFetch.IsZero() || bt.Before(oldestFetch)) {
			oldestFetch = bt
		}
		for _, e := range b.New {
			addEntry(e, bt)
		}
		for _, e := range b.Updated {
			addEntry(e, bt)
		}
	}

	// If stored maxModified predates the oldest block retained in deltaLog.json,
	// entries may have aged out of the log — trigger a full archive sync instead.
	if !oldestFetch.IsZero() && maxModified.Before(oldestFetch) {
		return nil, false
	}
	return todo, true
}

func fetchDeltaCVEs(
	ctx context.Context,
	store Store,
	cveIDs []string,
	workers int,
	batchSize int,
	nowFn func() time.Time,
	fetchFn func(ctx context.Context, cveID string) ([]byte, error),
) (SyncResult, error) {
	res := SyncResult{Mode: "delta"}
	if len(cveIDs) == 0 {
		return res, nil
	}

	jobs := make(chan string, len(cveIDs))
	for _, id := range cveIDs {
		jobs <- id
	}
	close(jobs)

	type outcome struct {
		rec Record
		err error
	}
	out := make(chan outcome, min(len(cveIDs), batchSize))
	var wg sync.WaitGroup
	for range min(workers, len(cveIDs)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if ctx.Err() != nil {
					return
				}
				raw, err := fetchFn(ctx, id)
				if err != nil {
					out <- outcome{err: fmt.Errorf("%s: %w", id, err)}
					continue
				}
				rec, err := ParseRecord(raw)
				if err != nil {
					out <- outcome{err: fmt.Errorf("%s: %w", id, err)}
					continue
				}
				if rec.Modified.IsZero() {
					rec.Modified = nowFn().UTC()
				}
				out <- outcome{rec: rec}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(out)
	}()

	batch := make([]Record, 0, batchSize)
	for o := range out {
		if o.err != nil {
			res.Failed++
			if res.Failed <= 5 {
				log.Printf("  WARNING: cvelist delta %v", o.err)
			}
			continue
		}
		batch = append(batch, o.rec)
		if len(batch) >= batchSize {
			if err := store.InsertCVERecords(ctx, batch); err != nil {
				return res, err
			}
			res.Fetched += len(batch)
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		if err := store.InsertCVERecords(ctx, batch); err != nil {
			return res, err
		}
		res.Fetched += len(batch)
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	return res, nil
}

func importZipArchive(ctx context.Context, store Store, zipPath string, batchSize int, nowFn func() time.Time) (SyncResult, error) {
	rc, err := zip.OpenReader(zipPath)
	if err != nil {
		return SyncResult{Mode: "full"}, fmt.Errorf("open zip %s: %w", filepath.Base(zipPath), err)
	}
	defer rc.Close()

	// Official midnight releases wrap <date>_all_CVEs_at_midnight.zip inside an
	// outer .zip.zip archive. Stream that single inner zip to a temp file when
	// present so random-access reading works within the disk budget.
	var hasJSON bool
	var nested []*zip.File
	for _, f := range rc.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := path.Base(f.Name)
		if strings.HasPrefix(base, "CVE-") && strings.HasSuffix(base, ".json") {
			hasJSON = true
			break
		}
		if strings.HasSuffix(strings.ToLower(base), ".zip") {
			nested = append(nested, f)
		}
	}

	if !hasJSON && len(nested) > 0 {
		total := SyncResult{Mode: "full"}
		for _, inner := range nested {
			tmpInner, err := extractZipEntryToTemp(inner)
			if err != nil {
				return total, err
			}
			r, err := importZipArchive(ctx, store, tmpInner, batchSize, nowFn)
			_ = os.Remove(tmpInner)
			total.Fetched += r.Fetched
			total.Failed += r.Failed
			if err != nil {
				return total, err
			}
		}
		return total, nil
	}

	res := SyncResult{Mode: "full"}
	batch := make([]Record, 0, batchSize)
	for _, f := range rc.File {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if f.FileInfo().IsDir() {
			continue
		}
		base := path.Base(f.Name)
		if !strings.HasPrefix(base, "CVE-") || !strings.HasSuffix(base, ".json") {
			continue
		}
		raw, err := readZipEntryLimited(f, maxRecordBytes)
		if err != nil {
			res.Failed++
			if res.Failed <= 5 {
				log.Printf("  WARNING: cvelist zip entry %s: %v", base, err)
			}
			continue
		}
		rec, err := ParseRecord(raw)
		if err != nil {
			res.Failed++
			if res.Failed <= 5 {
				log.Printf("  WARNING: cvelist parse %s: %v", base, err)
			}
			continue
		}
		if rec.Modified.IsZero() {
			rec.Modified = nowFn().UTC()
		}
		batch = append(batch, rec)
		if len(batch) >= batchSize {
			if err := store.InsertCVERecords(ctx, batch); err != nil {
				return res, err
			}
			res.Fetched += len(batch)
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		if err := store.InsertCVERecords(ctx, batch); err != nil {
			return res, err
		}
		res.Fetched += len(batch)
	}
	return res, nil
}

func extractZipEntryToTemp(f *zip.File) (string, error) {
	r, err := f.Open()
	if err != nil {
		return "", fmt.Errorf("open nested zip %s: %w", path.Base(f.Name), err)
	}
	defer r.Close()

	tmp, err := os.CreateTemp("", "cvelist-inner-*.zip")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	n, err := io.Copy(tmp, io.LimitReader(r, maxArchiveBytes+1))
	closeErr := tmp.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("extract nested zip: %w", err)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return "", closeErr
	}
	if n > maxArchiveBytes {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("nested zip exceeds %d bytes limit", maxArchiveBytes)
	}
	return tmpPath, nil
}

func readZipEntryLimited(f *zip.File, limit int64) ([]byte, error) {
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return readLimited(r, limit)
}

func readLimitedFile(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, limit)
}

func httpGetLimited(ctx context.Context, client *http.Client, rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "BOMHort-cve-refresher")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", redactURL(rawURL), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", redactURL(rawURL), resp.StatusCode)
	}
	return readLimited(resp.Body, limit)
}

func downloadTempArchive(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "BOMHort-cve-refresher")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", redactURL(rawURL), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", redactURL(rawURL), resp.StatusCode)
	}

	tmp, err := os.CreateTemp("", "cvelist-archive-*.zip")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxArchiveBytes+1))
	closeErr := tmp.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("download %s: %w", redactURL(rawURL), err)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return "", closeErr
	}
	if n > maxArchiveBytes {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("archive %s exceeds %d bytes limit", redactURL(rawURL), maxArchiveBytes)
	}
	return tmpPath, nil
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("payload exceeds %d bytes limit", limit)
	}
	return data, nil
}

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid url>"
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

package osvsnapshot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	json "github.com/goccy/go-json"
)

// DefaultSource is osv.dev's public export bucket.
const DefaultSource = "https://osv-vulnerabilities.storage.googleapis.com"

// Options configure a Sync.
type Options struct {
	// Dir is the snapshot directory.
	Dir string
	// Source is the base the exports are read from: an https:// URL laid
	// out like osv.dev's bucket ({ecosystem}/all.zip, all.zip), or a
	// file:// directory with the same layout for manually provisioned
	// exports.
	Source string
	// Ecosystems are the exports to include, by their OSV directory name.
	// []string{GlobalExport} takes the global archive instead.
	Ecosystems []string
	// MaxDownloadBytes bounds each export as downloaded, and
	// MaxUncompressedBytes its records once uncompressed. 0 means no limit.
	MaxDownloadBytes     int64
	MaxUncompressedBytes int64
	// HTTPClient fetches https sources; nil uses a client without an overall
	// timeout (exports are large; ctx bounds the sync).
	HTTPClient *http.Client
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Result is the outcome of a successful Sync.
type Result struct {
	Outcome  string
	Manifest Manifest
}

// Sync fetches the configured exports, validates them and activates them as
// a new snapshot. An export that has not changed since the active snapshot
// is not validated again, and when nothing changed the active snapshot stays
// and the outcome is OutcomeUnchanged. A failure of any kind leaves the
// active snapshot in place. Either way the attempt is recorded in
// status.json.
func Sync(ctx context.Context, o Options) (Result, error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	started := now()
	res, err := syncOnce(ctx, o, started)

	st, serr := readSyncStatus(o.Dir)
	if serr != nil {
		// A broken status file must not block recording this attempt.
		st = SyncStatus{}
	}
	st.LastAttemptAt = started
	if err != nil {
		st.LastResult, st.LastError = OutcomeFailed, err.Error()
	} else {
		st.LastResult, st.LastError, st.LastSuccessAt = res.Outcome, "", started
		if res.Outcome == OutcomeUpdated {
			st.LastUpdatedAt = started
		}
	}
	if werr := writeJSONAtomic(filepath.Join(o.Dir, statusFile), st); werr != nil && err == nil {
		err = fmt.Errorf("recording sync status: %w", werr)
	}
	return res, err
}

func syncOnce(ctx context.Context, o Options, now time.Time) (Result, error) {
	src, err := parseSource(o.Source)
	if err != nil {
		return Result{}, err
	}
	targets, global, err := targetsFor(o.Ecosystems)
	if err != nil {
		return Result{}, err
	}
	for _, d := range []string{snapshotsDir, stagingDir} {
		if err := os.MkdirAll(filepath.Join(o.Dir, d), 0o755); err != nil {
			return Result{}, err
		}
	}
	cleanStaging(o.Dir, now)

	var prev *Manifest
	if m, err := ActiveManifest(o.Dir); err == nil {
		prev = m
	}

	staging, err := os.MkdirTemp(filepath.Join(o.Dir, stagingDir), "sync-")
	if err != nil {
		return Result{}, err
	}
	activated := false
	defer func() {
		if !activated {
			_ = os.RemoveAll(staging)
		}
	}()

	files := make([]File, 0, len(targets))
	changed := prev == nil || len(prev.Files) != len(targets) || prev.Global != global
	for _, eco := range targets {
		var old *File
		oldDir := ""
		if prev != nil {
			if f, ok := prev.file(eco); ok {
				old, oldDir = &f, snapshotPath(o.Dir, prev.ID)
			}
		}
		f, fileChanged, err := fetchExport(ctx, o, src, eco, staging, old, oldDir)
		if err != nil {
			return Result{}, fmt.Errorf("%s: %w", exportLabel(eco), err)
		}
		changed = changed || fileChanged
		files = append(files, f)
	}

	if !changed {
		return Result{Outcome: OutcomeUnchanged, Manifest: *prev}, nil
	}

	m := Manifest{
		ID:        snapshotID(files),
		CreatedAt: now.UTC(),
		Source:    src.redacted(),
		Global:    global,
		Files:     files,
	}
	final := snapshotPath(o.Dir, m.ID)
	if _, err := os.Stat(filepath.Join(final, manifestFile)); err == nil {
		// The same exports were activated before (a revert upstream): reuse
		// that snapshot instead of keeping two copies.
		if existing, err := readManifest(o.Dir, m.ID); err == nil {
			m = existing
		}
	} else {
		if err := writeJSONAtomic(filepath.Join(staging, manifestFile), m); err != nil {
			return Result{}, err
		}
		_ = os.RemoveAll(final) // a half-written leftover without a manifest
		if err := os.Rename(staging, final); err != nil {
			return Result{}, err
		}
		activated = true
		if err := syncDir(filepath.Join(o.Dir, snapshotsDir)); err != nil {
			return Result{}, err
		}
	}
	if err := writeJSONAtomic(filepath.Join(o.Dir, currentFile), current{ID: m.ID}); err != nil {
		return Result{}, err
	}
	keep := map[string]bool{m.ID: true}
	if prev != nil {
		// Readers that read current.json just before the switch may still
		// open the previous snapshot.
		keep[prev.ID] = true
	}
	prune(o.Dir, keep)
	return Result{Outcome: OutcomeUpdated, Manifest: m}, nil
}

// targetsFor validates the configured ecosystems.
func targetsFor(ecosystems []string) (targets []string, global bool, err error) {
	seen := map[string]bool{}
	for _, e := range ecosystems {
		e = strings.TrimSpace(e)
		if e == "" || seen[e] {
			continue
		}
		if e == GlobalExport {
			global = true
			continue
		}
		if strings.ContainsAny(e, `/\`) || e == "." || e == ".." {
			return nil, false, fmt.Errorf("invalid ecosystem %q", e)
		}
		seen[e] = true
		targets = append(targets, e)
	}
	if global {
		if len(targets) > 0 {
			return nil, false, fmt.Errorf("the global export %q already covers every ecosystem; do not list others with it", GlobalExport)
		}
		return []string{GlobalExport}, true, nil
	}
	sort.Strings(targets)
	return targets, false, nil
}

func exportLabel(eco string) string {
	if eco == GlobalExport {
		return "global export"
	}
	return "ecosystem " + eco
}

// snapshotID derives a snapshot's id from its exports' content, so checking
// unchanged exports again yields the same id.
func snapshotID(files []File) string {
	h := sha256.New()
	for _, f := range files {
		fmt.Fprintf(h, "%s\x00%s\n", f.Ecosystem, f.SHA256)
	}
	return hex.EncodeToString(h.Sum(nil))[:20]
}

// source is a parsed Options.Source.
type source struct {
	u *url.URL
}

func parseSource(raw string) (source, error) {
	if strings.TrimSpace(raw) == "" {
		raw = DefaultSource
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return source{}, fmt.Errorf("invalid snapshot source: %w", err)
	}
	switch u.Scheme {
	case "https":
		if u.Host == "" {
			return source{}, fmt.Errorf("invalid snapshot source %q: no host", u.Redacted())
		}
	case "file":
		if u.Path == "" {
			return source{}, fmt.Errorf("invalid snapshot source %q: no path", raw)
		}
	default:
		return source{}, fmt.Errorf("unsupported snapshot source %q (want https:// or file://)", u.Redacted())
	}
	return source{u: u}, nil
}

func (s source) redacted() string {
	u := *s.u
	u.User = nil
	u.RawQuery = ""
	return u.String()
}

// exportPath is an export's location relative to the source.
func exportPath(eco string) string {
	if eco == GlobalExport {
		return "all.zip"
	}
	return eco + "/all.zip"
}

// fetchExport puts one export into staging and returns its File. changed is
// false when it is byte for byte the export the active snapshot already has;
// the validated copy and index are then linked from there.
func fetchExport(ctx context.Context, o Options, src source, eco, staging string, old *File, oldDir string) (File, bool, error) {
	name := fileName(eco)
	dst := filepath.Join(staging, name)
	f := File{Ecosystem: eco, Name: name}

	var etag string
	var err error
	switch src.u.Scheme {
	case "https":
		var notModified bool
		etag, notModified, err = download(ctx, o, src, eco, dst, old)
		if err != nil {
			return f, false, err
		}
		if notModified {
			return reuse(*old, oldDir, staging)
		}
	case "file":
		err = copyLimited(filepath.Join(src.u.Path, filepath.FromSlash(exportPath(eco))), dst, o.MaxDownloadBytes)
		if err != nil {
			return f, false, err
		}
	}

	size, sum, err := hashFile(dst)
	if err != nil {
		return f, false, err
	}
	if old != nil && old.SHA256 == sum && old.Size == size {
		_ = os.Remove(dst)
		return reuse(*old, oldDir, staging)
	}
	f.Size, f.SHA256, f.ETag = size, sum, etag

	idx, st, err := indexArchive(dst, o.MaxUncompressedBytes)
	if err != nil {
		return f, false, err
	}
	data, err := json.Marshal(idx)
	if err != nil {
		return f, false, err
	}
	if err := writeFileAtomic(dst+indexSuffix, data); err != nil {
		return f, false, err
	}
	digest := sha256.Sum256(data)
	f.IndexSize, f.IndexSHA256 = int64(len(data)), hex.EncodeToString(digest[:])
	f.Records, f.Withdrawn = st.records, st.withdrawn
	return f, true, nil
}

// reuse links an unchanged export and its index from the active snapshot.
func reuse(old File, oldDir, staging string) (File, bool, error) {
	for _, n := range []string{old.Name, old.Name + indexSuffix} {
		if err := linkOrCopy(filepath.Join(oldDir, n), filepath.Join(staging, n)); err != nil {
			return old, false, fmt.Errorf("reusing unchanged %s: %w", n, err)
		}
	}
	return old, false, nil
}

// downloadTimeout bounds one export's download. The global export is about
// 3 GB; a stalled transfer must fail the sync rather than hold the
// refresher, whose CronJob does not start another run while one is active.
const downloadTimeout = time.Hour

func download(ctx context.Context, o Options, src source, eco, dst string, old *File) (etag string, notModified bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	u := src.u.JoinPath(exportPath(eco))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", false, err
	}
	if old != nil && old.ETag != "" {
		req.Header.Set("If-None-Match", old.ETag)
	}
	client := o.HTTPClient
	if client == nil {
		client = defaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", false, fmt.Errorf("download failed: %w", stripURL(err))
	}
	defer resp.Body.Close()
	if resp.Request != nil && resp.Request.URL.Scheme != "https" {
		// An export rewritten in transit would plant or hide findings.
		return "", false, errors.New("download redirected to a non-https URL")
	}
	switch {
	case resp.StatusCode == http.StatusNotModified && old != nil:
		return old.ETag, true, nil
	case resp.StatusCode == http.StatusNotFound:
		return "", false, errors.New("the source has no such export")
	case resp.StatusCode != http.StatusOK:
		return "", false, fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	if o.MaxDownloadBytes > 0 && resp.ContentLength > o.MaxDownloadBytes {
		return "", false, fmt.Errorf("export is %d bytes, more than the download limit of %d", resp.ContentLength, o.MaxDownloadBytes)
	}
	n, err := writeLimited(dst, resp.Body, o.MaxDownloadBytes)
	if err != nil {
		return "", false, err
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return "", false, fmt.Errorf("download interrupted after %d of %d bytes", n, resp.ContentLength)
	}
	return resp.Header.Get("ETag"), false, nil
}

// defaultClient has no overall timeout, only bounds on the handshake and on
// waiting for the response to start.
var defaultClient = &http.Client{Transport: &http.Transport{
	Proxy:                 http.ProxyFromEnvironment,
	DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
	TLSHandshakeTimeout:   30 * time.Second,
	ResponseHeaderTimeout: 2 * time.Minute,
}}

// stripURL keeps an http error message free of the request URL.
func stripURL(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return uerr.Err
	}
	return err
}

func writeLimited(dst string, r io.Reader, limit int64) (int64, error) {
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return 0, err
	}
	src := r
	if limit > 0 {
		src = io.LimitReader(r, limit+1)
	}
	n, err := io.Copy(out, src)
	if err == nil && limit > 0 && n > limit {
		err = fmt.Errorf("export exceeds the download limit of %d bytes", limit)
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return n, err
}

func copyLimited(src, dst string, limit int64) error {
	in, err := os.Open(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("the source has no such export")
		}
		return err
	}
	defer in.Close()
	if info, err := in.Stat(); err == nil && limit > 0 && info.Size() > limit {
		return fmt.Errorf("export is %d bytes, more than the size limit of %d", info.Size(), limit)
	}
	_, err = writeLimited(dst, in, limit)
	return err
}

func hashFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func linkOrCopy(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	_, err = writeLimited(dst, in, 0)
	return err
}

// prune removes snapshots that are neither active nor the one before it.
func prune(dir string, keep map[string]bool) {
	entries, err := os.ReadDir(filepath.Join(dir, snapshotsDir))
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() && !keep[e.Name()] {
			_ = os.RemoveAll(filepath.Join(dir, snapshotsDir, e.Name()))
		}
	}
}

// cleanStaging removes what syncs that died left behind. A sync running
// concurrently is younger than a day and stays.
func cleanStaging(dir string, now time.Time) {
	path := filepath.Join(dir, stagingDir)
	entries, err := os.ReadDir(path)
	if err != nil {
		return
	}
	for _, e := range entries {
		info, err := e.Info()
		if err == nil && now.Sub(info.ModTime()) > 24*time.Hour {
			_ = os.RemoveAll(filepath.Join(path, e.Name()))
		}
	}
}

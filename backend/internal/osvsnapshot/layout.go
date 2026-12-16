// Package osvsnapshot evaluates packages against OSV export snapshots instead
// of api.osv.dev (OSV_MODE=local, #547).
//
// A snapshot is a set of official OSV exports ({ecosystem}/all.zip, or the
// global all.zip) that passed validation, plus a package index built from
// them. Snapshots are immutable and live in a directory:
//
//	<dir>/current.json                 the active snapshot's id
//	<dir>/status.json                  outcome of the last sync attempt
//	<dir>/evaluation.json              coverage of the last refresher run
//	<dir>/snapshots/<id>/manifest.json files, hashes, record counts
//	<dir>/snapshots/<id>/<file>.zip    an export, byte for byte
//	<dir>/snapshots/<id>/<file>.zip.index.json
//	<dir>/staging/                     syncs in progress
//
// Sync builds a new snapshot in staging and activates it with one rename of
// current.json, so a reader sees either the old snapshot or the new one,
// never a mix. A failed sync leaves the active snapshot alone. Where the
// consumers do not share a filesystem (Kubernetes without ReadWriteMany),
// the refresher publishes the snapshot to S3 and every consumer pulls the
// active one into its own directory before evaluating (Publish, Pull).
//
// Nothing here talks to api.osv.dev, and nothing downloads advisory data
// while packages are being looked up.
package osvsnapshot

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	json "github.com/goccy/go-json"
)

const (
	currentFile    = "current.json"
	statusFile     = "status.json"
	evaluationFile = "evaluation.json"
	manifestFile   = "manifest.json"
	snapshotsDir   = "snapshots"
	stagingDir     = "staging"
	indexSuffix    = ".index.json"

	// GlobalExport names the global all.zip, which holds every ecosystem.
	GlobalExport = "all"
)

// Sync outcomes, as recorded in status.json.
const (
	OutcomeUpdated   = "updated"   // a new snapshot was activated
	OutcomeUnchanged = "unchanged" // the exports were checked and had not changed
	OutcomeFailed    = "failed"    // the sync failed; the active snapshot was kept
)

// ReasonNotInSnapshot is the incomplete reason of a package whose ecosystem
// the active snapshot does not contain. The package-level reasons are in
// internal/advisory (advisory.LocalReasons).
const ReasonNotInSnapshot = "ecosystem-not-in-snapshot"

// ErrUnavailable means there is no usable snapshot: none was activated yet,
// or the active one is missing or corrupt. Evaluation must fail rather than
// fall back to anything.
var ErrUnavailable = errors.New("no usable OSV snapshot")

// Manifest describes one immutable snapshot.
type Manifest struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	// Source is where the exports came from, without credentials.
	Source string `json:"source"`
	// Global: the snapshot is the global export and covers every ecosystem.
	Global bool   `json:"global"`
	Files  []File `json:"files"`
}

// File is one export in a snapshot.
type File struct {
	// Ecosystem is the OSV export directory ("Debian", "Rocky Linux"), or
	// GlobalExport for the global archive.
	Ecosystem   string `json:"ecosystem"`
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
	IndexSize   int64  `json:"index_size"`
	IndexSHA256 string `json:"index_sha256"`
	// ETag is the server's tag for the download, used to ask whether an
	// export changed without fetching it again.
	ETag      string `json:"etag,omitempty"`
	Records   int    `json:"records"`
	Withdrawn int    `json:"withdrawn"`
}

// Ecosystems returns the ecosystems the snapshot covers.
func (m Manifest) Ecosystems() []string {
	out := make([]string, 0, len(m.Files))
	for _, f := range m.Files {
		out = append(out, f.Ecosystem)
	}
	return out
}

// validate checks the file names before any of them is joined to a path. A
// manifest comes from the snapshot directory or, on Kubernetes, from the
// bucket, so a name like "../../x" must not reach the filesystem. Each name
// must be the one Sync gives its ecosystem; the index name follows from it.
func (m Manifest) validate() error {
	seen := map[string]bool{}
	for _, f := range m.Files {
		if f.Ecosystem == "" || f.Name != fileName(f.Ecosystem) {
			return fmt.Errorf("manifest of %s: file %q does not match ecosystem %q", m.ID, f.Name, f.Ecosystem)
		}
		if seen[f.Name] {
			return fmt.Errorf("manifest of %s: file %q is listed twice", m.ID, f.Name)
		}
		seen[f.Name] = true
	}
	return nil
}

func (m Manifest) file(ecosystem string) (File, bool) {
	for _, f := range m.Files {
		if f.Ecosystem == ecosystem {
			return f, true
		}
	}
	return File{}, false
}

// SyncStatus is the outcome of the last sync attempt.
type SyncStatus struct {
	LastAttemptAt time.Time `json:"last_attempt_at"`
	LastResult    string    `json:"last_result"`
	LastError     string    `json:"last_error,omitempty"`
	// LastSuccessAt is when the exports were last confirmed current, by
	// activating a new snapshot or by finding them unchanged. The snapshot's
	// age is measured from it, so an unchanged export does not go stale.
	LastSuccessAt time.Time `json:"last_success_at,omitempty"`
	// LastUpdatedAt is when a new snapshot was last activated.
	LastUpdatedAt time.Time `json:"last_updated_at,omitempty"`
}

// Evaluation is the coverage of the last refresher run. It holds counts and
// ecosystem names only, never package names or versions.
type Evaluation struct {
	At         time.Time `json:"at"`
	SnapshotID string    `json:"snapshot_id"`
	Coverage
}

// fileName turns an ecosystem into a file name ("Rocky Linux" →
// "Rocky_Linux.zip").
var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

func fileName(ecosystem string) string {
	return unsafeName.ReplaceAllString(ecosystem, "_") + ".zip"
}

type current struct {
	ID string `json:"id"`
}

func snapshotPath(dir, id string) string { return filepath.Join(dir, snapshotsDir, id) }

var snapshotIDRe = regexp.MustCompile(`^[0-9a-f]{20}$`)

// readCurrent returns the active snapshot's id, "" when none was activated.
func readCurrent(dir string) (string, error) {
	var c current
	if err := readJSON(filepath.Join(dir, currentFile), &c); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	if !snapshotIDRe.MatchString(c.ID) {
		return "", fmt.Errorf("%s: invalid snapshot id %q", currentFile, c.ID)
	}
	return c.ID, nil
}

func readManifest(dir, id string) (Manifest, error) {
	var m Manifest
	if err := readJSON(filepath.Join(snapshotPath(dir, id), manifestFile), &m); err != nil {
		return m, err
	}
	if m.ID != id {
		return m, fmt.Errorf("manifest of %s names snapshot %q", id, m.ID)
	}
	return m, m.validate()
}

// ActiveManifest returns the manifest of the active snapshot, nil when none
// was activated.
func ActiveManifest(dir string) (*Manifest, error) {
	id, err := readCurrent(dir)
	if err != nil || id == "" {
		return nil, err
	}
	m, err := readManifest(dir, id)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func readSyncStatus(dir string) (SyncStatus, error) {
	var s SyncStatus
	err := readJSON(filepath.Join(dir, statusFile), &s)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return s, err
}

// WriteEvaluation records the coverage of a refresher run next to the
// snapshot it ran against.
func WriteEvaluation(dir string, e Evaluation) error {
	return writeJSONAtomic(filepath.Join(dir, evaluationFile), e)
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}

// writeJSONAtomic replaces path with v: written to a temporary file in the
// same directory, synced, then renamed over the old one.
func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// Some filesystems do not support syncing a directory; the rename is
	// still atomic there.
	_ = d.Sync()
	return nil
}

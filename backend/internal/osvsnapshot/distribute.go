package osvsnapshot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	json "github.com/goccy/go-json"

	s3client "github.com/seebom-labs/bomhort/backend/internal/s3"
)

// Location is a snapshot store in S3, for deployments whose consumers do not
// share a filesystem. Its layout mirrors the snapshot directory under Prefix:
// current.json, status.json, evaluation.json and snapshots/<id>/….
type Location struct {
	store  objectStore
	bucket string
	prefix string
}

type objectStore interface {
	GetObject(ctx context.Context, bucket, key string) (io.ReadCloser, error)
	PutObject(ctx context.Context, bucket, key string, body io.Reader, size int64) error
}

// NewS3Location returns the store at s3://bucket/prefix.
func NewS3Location(c *s3client.Client, bucket, prefix string) *Location {
	return newLocation(c, bucket, prefix)
}

func newLocation(store objectStore, bucket, prefix string) *Location {
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	return &Location{store: store, bucket: bucket, prefix: prefix}
}

// String names the store, for logs.
func (l *Location) String() string { return "s3://" + l.bucket + "/" + l.prefix }

func (l *Location) key(parts ...string) string { return l.prefix + path.Join(parts...) }

// get reads a small object. It returns fs.ErrNotExist for a missing one.
func (l *Location) get(ctx context.Context, key string) ([]byte, error) {
	rc, err := l.store.GetObject(ctx, l.bucket, key)
	if err != nil {
		return nil, notFound(err)
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxRecordBytes))
	if err != nil {
		return nil, notFound(err)
	}
	return data, nil
}

func notFound(err error) error {
	if s3client.IsObjectNotFound(err) {
		return fmt.Errorf("%w: %v", fs.ErrNotExist, err)
	}
	return err
}

func (l *Location) getJSON(ctx context.Context, key string, v any) error {
	data, err := l.get(ctx, key)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	return nil
}

func (l *Location) putFile(ctx context.Context, key, file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	return l.store.PutObject(ctx, l.bucket, key, f, info.Size())
}

func (l *Location) putBytes(ctx context.Context, key string, data []byte) error {
	return l.store.PutObject(ctx, l.bucket, key, bytes.NewReader(data), int64(len(data)))
}

// Publish copies the snapshot directory's state to the store: the active
// snapshot's files when the store does not have it yet, then the status and
// evaluation documents, and the pointer last. A consumer that reads the
// pointer therefore always finds the complete snapshot behind it.
func Publish(ctx context.Context, dir string, l *Location) error {
	id, err := readCurrent(dir)
	if err != nil {
		return err
	}
	if id != "" {
		var remote current
		err := l.getJSON(ctx, l.key(currentFile), &remote)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("reading %s: %w", l.key(currentFile), err)
		}
		if remote.ID != id {
			m, err := readManifest(dir, id)
			if err != nil {
				return err
			}
			local := snapshotPath(dir, id)
			for _, f := range m.Files {
				for _, n := range []string{f.Name, f.Name + indexSuffix} {
					if err := l.putFile(ctx, l.key(snapshotsDir, id, n), filepath.Join(local, n)); err != nil {
						return fmt.Errorf("uploading %s: %w", n, err)
					}
				}
			}
			if err := l.putFile(ctx, l.key(snapshotsDir, id, manifestFile), filepath.Join(local, manifestFile)); err != nil {
				return err
			}
		}
	}
	for _, n := range []string{statusFile, evaluationFile} {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := l.putBytes(ctx, l.key(n), data); err != nil {
			return err
		}
	}
	if id == "" {
		return nil
	}
	data, err := json.Marshal(current{ID: id})
	if err != nil {
		return err
	}
	return l.putBytes(ctx, l.key(currentFile), data)
}

// Pull makes the snapshot published in the store the active one in dir. It
// downloads only when dir does not have that snapshot yet, verifies every
// file against the manifest, and activates it like Sync does. changed
// reports whether anything was downloaded.
func Pull(ctx context.Context, dir string, l *Location) (changed bool, err error) {
	var remote current
	if err := l.getJSON(ctx, l.key(currentFile), &remote); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("%w: none has been published to %s", ErrUnavailable, l)
		}
		return false, err
	}
	if !snapshotIDRe.MatchString(remote.ID) {
		return false, fmt.Errorf("%w: %s names an invalid snapshot id", ErrUnavailable, l.key(currentFile))
	}
	if local, err := readCurrent(dir); err == nil && local == remote.ID {
		if _, err := readManifest(dir, local); err == nil {
			return false, nil
		}
	}

	var m Manifest
	if err := l.getJSON(ctx, l.key(snapshotsDir, remote.ID, manifestFile), &m); err != nil {
		return false, fmt.Errorf("%w: manifest of %s: %v", ErrUnavailable, remote.ID, err)
	}
	if m.ID != remote.ID {
		return false, fmt.Errorf("%w: manifest of %s names snapshot %q", ErrUnavailable, remote.ID, m.ID)
	}
	if err := m.validate(); err != nil {
		return false, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	for _, d := range []string{snapshotsDir, stagingDir} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			return false, err
		}
	}
	staging, err := os.MkdirTemp(filepath.Join(dir, stagingDir), "pull-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(staging) // no-op once renamed
	for _, f := range m.Files {
		for _, n := range []struct {
			name string
			size int64
			sum  string
		}{{f.Name, f.Size, f.SHA256}, {f.Name + indexSuffix, f.IndexSize, f.IndexSHA256}} {
			if err := l.download(ctx, l.key(snapshotsDir, remote.ID, n.name), filepath.Join(staging, n.name), n.size); err != nil {
				return false, fmt.Errorf("downloading %s: %w", n.name, err)
			}
			if err := verifyFile(filepath.Join(staging, n.name), n.size, n.sum); err != nil {
				return false, fmt.Errorf("%w: %v", ErrUnavailable, err)
			}
		}
	}
	if err := writeJSONAtomic(filepath.Join(staging, manifestFile), m); err != nil {
		return false, err
	}
	final := snapshotPath(dir, m.ID)
	_ = os.RemoveAll(final)
	if err := os.Rename(staging, final); err != nil {
		return false, err
	}
	prevID, _ := readCurrent(dir)
	if err := writeJSONAtomic(filepath.Join(dir, currentFile), current{ID: m.ID}); err != nil {
		return false, err
	}
	prune(dir, map[string]bool{m.ID: true, prevID: true})
	return true, nil
}

func (l *Location) download(ctx context.Context, key, dst string, size int64) error {
	rc, err := l.store.GetObject(ctx, l.bucket, key)
	if err != nil {
		return notFound(err)
	}
	defer rc.Close()
	n, err := writeLimited(dst, rc, size)
	if err != nil && n <= size {
		return notFound(err)
	}
	if n != size {
		// Not a transport problem: the store holds something else than the
		// manifest describes.
		return fmt.Errorf("%w: %s does not match the manifest", ErrUnavailable, path.Base(key))
	}
	return nil
}

// Status is everything known about the snapshot state, for the API.
type Status struct {
	Snapshot   *Manifest
	Sync       *SyncStatus
	Evaluation *Evaluation
}

// ReadStatus reads the snapshot state from dir, or from the store when l is
// set. Missing documents are left nil: a fresh installation has none.
func ReadStatus(ctx context.Context, dir string, l *Location) (Status, error) {
	var st Status
	var cur current
	read := func(name string, v any) (bool, error) {
		var err error
		if l != nil {
			err = l.getJSON(ctx, l.key(name), v)
		} else {
			err = readJSON(filepath.Join(dir, name), v)
		}
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}
	ok, err := read(currentFile, &cur)
	if err != nil {
		return st, err
	}
	if ok && cur.ID != "" {
		if !snapshotIDRe.MatchString(cur.ID) {
			return st, fmt.Errorf("%s names an invalid snapshot id", currentFile)
		}
		var m Manifest
		if ok, err := read(path.Join(snapshotsDir, cur.ID, manifestFile), &m); err != nil {
			return st, err
		} else if ok {
			st.Snapshot = &m
		}
	}
	var s SyncStatus
	if ok, err := read(statusFile, &s); err != nil {
		return st, err
	} else if ok {
		st.Sync = &s
	}
	var e Evaluation
	if ok, err := read(evaluationFile, &e); err != nil {
		return st, err
	} else if ok {
		st.Evaluation = &e
	}
	return st, nil
}

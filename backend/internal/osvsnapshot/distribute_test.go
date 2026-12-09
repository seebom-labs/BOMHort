package osvsnapshot

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
)

// memStore is an in-memory bucket that reports missing keys like S3 does.
type memStore struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    []string
	fail    bool
}

func newMemStore() *memStore { return &memStore{objects: map[string][]byte{}} }

func (m *memStore) GetObject(_ context.Context, bucket, key string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return nil, errors.New("connection refused")
	}
	data, ok := m.objects[bucket+"/"+key]
	if !ok {
		return nil, minio.ErrorResponse{Code: "NoSuchKey", StatusCode: 404}
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (m *memStore) PutObject(_ context.Context, bucket, key string, body io.Reader, size int64) error {
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return errors.New("size mismatch")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[bucket+"/"+key] = data
	m.puts = append(m.puts, key)
	return nil
}

func TestPublishAndPull(t *testing.T) {
	srv := newExportServer(t)
	srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21")), "")
	refresher := t.TempDir()
	res := mustSync(t, srv.options(refresher, "npm"))
	if err := WriteEvaluation(refresher, Evaluation{At: time.Now(), SnapshotID: res.Manifest.ID, Coverage: Coverage{Checked: 3}}); err != nil {
		t.Fatal(err)
	}

	store := newMemStore()
	loc := newLocation(store, "fleet", "_bomhort/osv-snapshots")
	if err := Publish(context.Background(), refresher, loc); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if last := store.puts[len(store.puts)-1]; last != "_bomhort/osv-snapshots/current.json" {
		t.Fatalf("pointer must be written last, last put was %s", last)
	}

	// Publishing again uploads only the small documents.
	store.puts = nil
	if err := Publish(context.Background(), refresher, loc); err != nil {
		t.Fatal(err)
	}
	for _, k := range store.puts {
		if strings.Contains(k, "/snapshots/") {
			t.Fatalf("unchanged snapshot uploaded again: %s", k)
		}
	}

	worker := t.TempDir()
	changed, err := Pull(context.Background(), worker, loc)
	if err != nil || !changed {
		t.Fatalf("Pull = %v, %v", changed, err)
	}
	s, err := Open(worker)
	if err != nil {
		t.Fatal(err)
	}
	if got := matchIDs(t, s, vulnerableNPM); len(got[0].IDs) != 1 {
		t.Fatalf("pulled snapshot: %+v", got)
	}
	s.Close()
	if changed, err := Pull(context.Background(), worker, loc); err != nil || changed {
		t.Fatalf("second Pull = %v, %v; want nothing downloaded", changed, err)
	}

	st, err := ReadStatus(context.Background(), "", loc)
	if err != nil {
		t.Fatal(err)
	}
	if st.Snapshot == nil || st.Snapshot.ID != res.Manifest.ID || st.Sync == nil || st.Sync.LastResult != OutcomeUpdated || st.Evaluation == nil || st.Evaluation.Checked != 3 {
		t.Fatalf("ReadStatus = %+v", st)
	}
}

func TestPullRejectsTamperedObject(t *testing.T) {
	srv := newExportServer(t)
	srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21")), "")
	refresher := t.TempDir()
	res := mustSync(t, srv.options(refresher, "npm"))
	store := newMemStore()
	loc := newLocation(store, "fleet", "osv/")
	if err := Publish(context.Background(), refresher, loc); err != nil {
		t.Fatal(err)
	}
	store.objects["fleet/osv/snapshots/"+res.Manifest.ID+"/npm.zip"] = exportZip(t, npmRecord("GHSA-1", "1.0.0"))

	worker := t.TempDir()
	if _, err := Pull(context.Background(), worker, loc); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Pull of a tampered object = %v, want ErrUnavailable", err)
	}
	if id, _ := readCurrent(worker); id != "" {
		t.Fatalf("tampered snapshot activated: %s", id)
	}
}

func TestProviderWithStore(t *testing.T) {
	store := newMemStore()
	loc := newLocation(store, "fleet", "osv/")
	p := NewProvider(t.TempDir(), loc)
	defer p.Close()
	if _, err := p.Begin(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Begin before anything was published = %v, want ErrUnavailable", err)
	}

	srv := newExportServer(t)
	srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21")), "")
	refresher := t.TempDir()
	mustSync(t, srv.options(refresher, "npm"))
	if err := Publish(context.Background(), refresher, loc); err != nil {
		t.Fatal(err)
	}
	p.lastPull = time.Time{}
	scan, err := p.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	scan.Close()

	// The store going away does not take the local copy with it.
	store.fail = true
	p.lastPull = time.Time{}
	scan, err = p.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin with the store unreachable: %v", err)
	}
	scan.Close()
}

func TestReadStatusOfFreshInstallation(t *testing.T) {
	st, err := ReadStatus(context.Background(), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.Snapshot != nil || st.Sync != nil || st.Evaluation != nil {
		t.Fatalf("ReadStatus = %+v, want nothing", st)
	}
}

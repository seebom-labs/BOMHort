package kev

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testFeedJSON = `{
	"catalogVersion": "2026.12.01",
	"dateReleased": "2026-12-01T12:00:00Z",
	"vulnerabilities": [
		{
			"cveID": "CVE-2021-44228",
			"dateAdded": "2021-12-10",
			"dueDate": "2021-12-24",
			"knownRansomwareCampaignUse": "Known",
			"requiredAction": "Apply updates."
		}
	]
}`

type memStore struct {
	meta    SnapshotMeta
	metaErr error
	insErr  error
	rows    []Row
	inserts int
}

func (m *memStore) LatestKEVMeta(_ context.Context, _ string) (SnapshotMeta, error) {
	return m.meta, m.metaErr
}

func (m *memStore) InsertKEVEntries(_ context.Context, rows []Row) error {
	if m.insErr != nil {
		return m.insErr
	}
	m.inserts++
	m.rows = append([]Row(nil), rows...)
	return nil
}

func staticFetcher(body string) Fetcher {
	return func(_ context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(body)), nil
	}
}

func TestSyncCISA_InsertsAndSkipsUnchanged(t *testing.T) {
	now := time.Date(2026, 12, 1, 14, 0, 5, 500, time.UTC)
	store := &memStore{}

	res, err := SyncCISA(context.Background(), store, staticFetcher(testFeedJSON), DefaultFeedURL, now)
	if err != nil {
		t.Fatalf("first SyncCISA failed: %v", err)
	}
	if res.Skipped || res.Entries != 1 || store.inserts != 1 {
		t.Fatalf("first sync = %+v (inserts=%d), want inserted 1", res, store.inserts)
	}
	if !store.rows[0].FetchedAt.Equal(now.Truncate(time.Second)) {
		t.Errorf("FetchedAt = %v, want %v", store.rows[0].FetchedAt, now.Truncate(time.Second))
	}

	// Same catalogVersion + dateReleased -> skip.
	store.meta = SnapshotMeta{CatalogVersion: "2026.12.01", DateReleased: "2026-12-01T12:00:00Z"}
	res, err = SyncCISA(context.Background(), store, staticFetcher(testFeedJSON), DefaultFeedURL, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("second SyncCISA failed: %v", err)
	}
	if !res.Skipped || store.inserts != 1 {
		t.Fatalf("second sync = %+v (inserts=%d), want skipped", res, store.inserts)
	}

	// Same catalogVersion, newer dateReleased (same-day CISA re-publish) -> insert.
	sameDayUpdate := strings.ReplaceAll(testFeedJSON, "12:00:00Z", "18:00:00Z")
	res, err = SyncCISA(context.Background(), store, staticFetcher(sameDayUpdate), DefaultFeedURL, now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("third SyncCISA failed: %v", err)
	}
	if res.Skipped || store.inserts != 2 {
		t.Fatalf("third sync = %+v (inserts=%d), want inserted on newer dateReleased", res, store.inserts)
	}
}

func TestSyncCISA_ErrorsDoNotInsert(t *testing.T) {
	store := &memStore{}
	now := time.Now().UTC()

	if _, err := SyncCISA(context.Background(), store, staticFetcher(`{"vulnerabilities":[]}`), DefaultFeedURL, now); err == nil {
		t.Fatal("expected error on empty feed")
	}
	if store.inserts != 0 {
		t.Errorf("expected 0 inserts on empty feed, got %d", store.inserts)
	}

	store.metaErr = errors.New("db down")
	if _, err := SyncCISA(context.Background(), store, staticFetcher(testFeedJSON), DefaultFeedURL, now); err == nil {
		t.Fatal("expected error when LatestKEVMeta fails")
	}
}

func TestHTTPFetcher_FileAndHTTPSOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kev.json")
	if err := os.WriteFile(path, []byte(testFeedJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	fetch := HTTPFetcher(&http.Client{Timeout: 5 * time.Second})

	// file:// mirror works.
	rc, err := fetch(context.Background(), "file://"+path)
	if err != nil {
		t.Fatalf("file:// fetch failed: %v", err)
	}
	cat, err := ParseCISA(rc)
	rc.Close()
	if err != nil || len(cat.Entries) != 1 {
		t.Fatalf("ParseCISA from file:// = (%+v, %v), want 1 entry", cat, err)
	}

	// Plain http:// is rejected.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(testFeedJSON))
	}))
	defer srv.Close()
	if _, err := fetch(context.Background(), srv.URL); err == nil {
		t.Fatal("expected http:// to be rejected")
	}

	// HTTPS server works.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(testFeedJSON))
	}))
	defer tlsSrv.Close()
	tlsFetch := HTTPFetcher(tlsSrv.Client())
	rc, err = tlsFetch(context.Background(), tlsSrv.URL)
	if err != nil {
		t.Fatalf("https:// fetch failed: %v", err)
	}
	rc.Close()

	// Redirect from HTTPS to plain HTTP is rejected.
	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL, http.StatusFound)
	}))
	defer redirSrv.Close()
	redirFetch := HTTPFetcher(redirSrv.Client())
	if _, err := redirFetch(context.Background(), redirSrv.URL); err == nil {
		t.Fatal("expected redirect to http:// to be rejected")
	}
}

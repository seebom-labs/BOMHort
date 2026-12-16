package kev

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	meta     SnapshotMeta
	metaErr  error
	insErr   error
	rows     []Row
	inserts  int
	statuses []SyncStatus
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

func (m *memStore) RecordKEVSyncStatus(_ context.Context, s SyncStatus) error {
	m.statuses = append(m.statuses, s)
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
	if got := store.statuses[len(store.statuses)-1]; got.Status != SyncResultLoaded || got.EntryCount != 1 || got.LastSuccessAt.IsZero() {
		t.Errorf("first status = %+v, want loaded", got)
	}

	// Same catalogVersion + dateReleased -> skip entries insert, but record unchanged status check.
	store.meta = SnapshotMeta{
		CatalogVersion: "2026.12.01",
		DateReleased:   "2026-12-01T12:00:00Z",
		EntryCount:     1,
		LastSuccessAt:  now.Truncate(time.Second),
	}
	res, err = SyncCISA(context.Background(), store, staticFetcher(testFeedJSON), DefaultFeedURL, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("second SyncCISA failed: %v", err)
	}
	if !res.Skipped || store.inserts != 1 {
		t.Fatalf("second sync = %+v (inserts=%d), want skipped", res, store.inserts)
	}
	if got := store.statuses[len(store.statuses)-1]; got.Status != SyncResultUnchanged || !got.LastSuccessAt.Equal(now.Add(time.Hour).Truncate(time.Second)) {
		t.Errorf("second status = %+v, want unchanged with updated LastSuccessAt", got)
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
	store := &memStore{
		meta: SnapshotMeta{
			CatalogVersion: "2026.11.01",
			DateReleased:   "2026-11-01T12:00:00Z",
			EntryCount:     5,
			LastSuccessAt:  time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC),
		},
	}
	now := time.Now().UTC().Truncate(time.Second)

	if _, err := SyncCISA(context.Background(), store, staticFetcher(`{"vulnerabilities":[]}`), DefaultFeedURL, now); err == nil {
		t.Fatal("expected error on empty feed")
	}
	if store.inserts != 0 {
		t.Errorf("expected 0 inserts on empty feed, got %d", store.inserts)
	}
	if len(store.statuses) != 1 || store.statuses[0].Status != SyncResultFailed || store.statuses[0].CatalogVersion != "2026.11.01" || store.statuses[0].LastError == "" {
		t.Errorf("expected failed status preserving previous metadata, got %+v", store.statuses)
	}

	if err := RecordSkipped(context.Background(), store, SourceCISA, now.Add(time.Minute)); err != nil {
		t.Fatalf("RecordSkipped failed: %v", err)
	}
	if got := store.statuses[len(store.statuses)-1]; got.Status != SyncResultSkipped || got.EntryCount != 5 {
		t.Errorf("skipped status = %+v, want skipped with EntryCount=5", got)
	}

	store.metaErr = errors.New("db down")
	if _, err := SyncCISA(context.Background(), store, staticFetcher(testFeedJSON), DefaultFeedURL, now); err == nil {
		t.Fatal("expected error when LatestKEVMeta fails")
	}
}

func TestSyncCISA_RefusesSuddenShrink(t *testing.T) {
	prevTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	store := &memStore{
		meta: SnapshotMeta{
			CatalogVersion: "2026.12.01",
			DateReleased:   "2026-12-01T12:00:00Z",
			EntryCount:     1826,
			LastSuccessAt:  prevTime,
		},
	}
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	// A valid 1-entry feed with a newer catalogVersion must NOT replace a
	// populated 1,826-entry catalogue.
	oneEntryUpdate := strings.ReplaceAll(testFeedJSON, "2026.12.01", "2026.12.02")
	_, err := SyncCISA(context.Background(), store, staticFetcher(oneEntryUpdate), DefaultFeedURL, now)
	if !errors.Is(err, ErrUnexpectedShrink) {
		t.Fatalf("expected ErrUnexpectedShrink, got %v", err)
	}
	if store.inserts != 0 {
		t.Errorf("expected 0 inserts on sudden shrink, got %d", store.inserts)
	}
	if len(store.statuses) != 1 {
		t.Fatalf("expected 1 recorded status, got %d", len(store.statuses))
	}
	got := store.statuses[0]
	if got.Status != SyncResultFailed || got.CatalogVersion != "2026.12.01" || got.EntryCount != 1826 || !got.LastSuccessAt.Equal(prevTime) {
		t.Errorf("status = %+v, want failed preserving previous snapshot", got)
	}
	if !strings.Contains(got.LastError, "1826") || !strings.Contains(got.LastError, "1") {
		t.Errorf("LastError = %q, want entry counts mentioned", got.LastError)
	}

	// Guard boundaries:
	// - 100 -> 50 (exact half): accepted
	// - 100 -> 49 (>50% shrink from populated catalogue): refused
	// - 49 -> 1 (below MinPopulatedEntries): accepted
	makeFeed := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"catalogVersion":"2026.12.02","dateReleased":"2026-12-02T12:00:00Z","vulnerabilities":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"cveID":"CVE-2026-%04d","dateAdded":"2026-12-01","dueDate":"2026-12-21"}`, i+1)
		}
		b.WriteString(`]}`)
		return b.String()
	}

	boundaryCases := []struct {
		name      string
		prevCount uint64
		newCount  int
		wantErr   bool
	}{
		{"exact half accepted (100->50)", 100, 50, false},
		{"just under half refused (100->49)", 100, 49, true},
		{"below MinPopulatedEntries accepted (49->1)", 49, 1, false},
	}
	for _, tc := range boundaryCases {
		t.Run(tc.name, func(t *testing.T) {
			st := &memStore{
				meta: SnapshotMeta{
					CatalogVersion: "2026.12.01",
					DateReleased:   "2026-12-01T12:00:00Z",
					EntryCount:     tc.prevCount,
					LastSuccessAt:  prevTime,
				},
			}
			res, err := SyncCISA(context.Background(), st, staticFetcher(makeFeed(tc.newCount)), DefaultFeedURL, now)
			if tc.wantErr {
				if !errors.Is(err, ErrUnexpectedShrink) {
					t.Fatalf("expected ErrUnexpectedShrink, got %v", err)
				}
				if st.inserts != 0 {
					t.Errorf("expected 0 inserts on refusal, got %d", st.inserts)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Entries != tc.newCount || st.inserts != 1 {
				t.Errorf("res = %+v (inserts=%d), want %d entries inserted", res, st.inserts, tc.newCount)
			}
		})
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

func TestCappedReader_EnforcesMaxFeedBytes(t *testing.T) {
	// Exactly MaxFeedBytes succeeds.
	exact := capped(io.NopCloser(bytes.NewReader(make([]byte, MaxFeedBytes))))
	n, err := io.Copy(io.Discard, exact)
	if err != nil {
		t.Fatalf("reading exact MaxFeedBytes failed: %v", err)
	}
	if n != MaxFeedBytes {
		t.Fatalf("read %d bytes, want %d", n, MaxFeedBytes)
	}

	// MaxFeedBytes + 1 fails with ErrTooLarge.
	over := capped(io.NopCloser(bytes.NewReader(make([]byte, MaxFeedBytes+1))))
	_, err = io.Copy(io.Discard, over)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized feed err = %v, want ErrTooLarge", err)
	}
}

func TestSanitizeSyncError_StripsURLAndToken(t *testing.T) {
	rawErr := fmt.Errorf("fetch: %w", &url.Error{
		Op:  "Get",
		URL: "https://user:s3cr3t@mirror.example.test/kev.json?token=tok_live_12345",
		Err: errors.New("dial tcp: connection refused"),
	})
	got := SanitizeSyncError(rawErr)
	for _, secret := range []string{"mirror.example.test", "s3cr3t", "tok_live_12345", "https://"} {
		if strings.Contains(got, secret) {
			t.Errorf("SanitizeSyncError leaked %q in %q", secret, got)
		}
	}
	if !strings.Contains(got, "connection refused") {
		t.Errorf("SanitizeSyncError dropped root cause: %q", got)
	}

	// Verify SyncCISA persists the sanitized error in last_error.
	store := &memStore{}
	failingFetch := func(_ context.Context, _ string) (io.ReadCloser, error) {
		return nil, &url.Error{
			Op:  "Get",
			URL: "https://mirror.example.test/kev.json?token=tok_live_99999",
			Err: errors.New("TLS handshake timeout"),
		}
	}
	if _, err := SyncCISA(context.Background(), store, failingFetch, "https://mirror.example.test/kev.json?token=tok_live_99999", time.Now()); err == nil {
		t.Fatal("expected SyncCISA error")
	}
	if len(store.statuses) != 1 || store.statuses[0].Status != SyncResultFailed {
		t.Fatalf("expected failed status, got %+v", store.statuses)
	}
	if strings.Contains(store.statuses[0].LastError, "tok_live_99999") || strings.Contains(store.statuses[0].LastError, "mirror.example.test") {
		t.Errorf("last_error leaked URL/token: %q", store.statuses[0].LastError)
	}
}

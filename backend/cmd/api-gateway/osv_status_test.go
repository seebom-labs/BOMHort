package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/osvsnapshot"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func getOSVStatus(t *testing.T, h http.HandlerFunc) (int, dto.OSVStatus, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/v1/osv/status", nil))
	var out dto.OSVStatus
	body := rec.Body.String()
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
	}
	return rec.Code, out, body
}

func TestOSVStatusRemote(t *testing.T) {
	code, st, body := getOSVStatus(t, osvStatusHandler("remote", 48*time.Hour, nil, time.Now))
	if code != http.StatusOK || st.Mode != "remote" || st.State != "" || st.Snapshot != nil {
		t.Fatalf("remote status = %d %s", code, body)
	}
}

func TestOSVStatusLocalStates(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	snapshot := &osvsnapshot.Manifest{
		ID: "0123456789abcdef0123", CreatedAt: now.Add(-72 * time.Hour),
		Files: []osvsnapshot.File{{Ecosystem: "Debian", Records: 120, Withdrawn: 20}, {Ecosystem: "npm", Records: 50}},
	}
	synced := func(result string, success time.Time) *osvsnapshot.SyncStatus {
		return &osvsnapshot.SyncStatus{LastAttemptAt: now.Add(-time.Hour), LastResult: result, LastSuccessAt: success, LastUpdatedAt: now.Add(-72 * time.Hour)}
	}
	cases := []struct {
		name  string
		st    osvsnapshot.Status
		state string
		stale bool
		age   int64
	}{
		{name: "nothing synced yet", st: osvsnapshot.Status{}, state: "missing"},
		{
			name:  "unchanged export re-checked an hour ago is fresh",
			st:    osvsnapshot.Status{Snapshot: snapshot, Sync: synced(osvsnapshot.OutcomeUnchanged, now.Add(-time.Hour))},
			state: "ok", age: 3600,
		},
		{
			name:  "no successful check for three days",
			st:    osvsnapshot.Status{Snapshot: snapshot, Sync: synced(osvsnapshot.OutcomeUpdated, now.Add(-72*time.Hour))},
			state: "stale", stale: true, age: 72 * 3600,
		},
		{
			name: "failed sync on an older snapshot",
			st: osvsnapshot.Status{Snapshot: snapshot, Sync: &osvsnapshot.SyncStatus{
				LastAttemptAt: now, LastResult: osvsnapshot.OutcomeFailed, LastError: "ecosystem npm: download failed: HTTP 503",
				LastSuccessAt: now.Add(-30 * time.Hour),
			}},
			state: "sync_failed", age: 30 * 3600,
		},
		{
			name: "refresh could not evaluate every package",
			st: osvsnapshot.Status{
				Snapshot: snapshot, Sync: synced(osvsnapshot.OutcomeUpdated, now.Add(-time.Hour)),
				Evaluation: &osvsnapshot.Evaluation{At: now, SnapshotID: snapshot.ID, Coverage: osvsnapshot.Coverage{
					Checked: 100, Incomplete: 7, Reasons: map[string]int{"unsupported-ecosystem": 7}, MissingEcosystems: nil,
				}},
			},
			state: "incomplete", age: 3600,
		},
		{
			name:  "snapshot provisioned without a sync status",
			st:    osvsnapshot.Status{Snapshot: snapshot},
			state: "stale", stale: true, age: 72 * 3600,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			read := func(context.Context) (osvsnapshot.Status, error) { return c.st, nil }
			code, st, body := getOSVStatus(t, osvStatusHandler("local", 48*time.Hour, read, func() time.Time { return now }))
			if code != http.StatusOK {
				t.Fatalf("status %d: %s", code, body)
			}
			if st.Mode != "local" || st.State != c.state || st.Stale != c.stale || st.MaxAgeSeconds != 48*3600 {
				t.Fatalf("got %s", body)
			}
			if c.age != 0 && (st.AgeSeconds == nil || *st.AgeSeconds != c.age) {
				t.Fatalf("age = %v, want %d (%s)", st.AgeSeconds, c.age, body)
			}
			if st.Snapshot != nil && (st.Snapshot.Records != 150 || len(st.Snapshot.Ecosystems) != 2) {
				t.Fatalf("snapshot = %+v", st.Snapshot)
			}
			if st.Coverage != nil && (st.Coverage.MissingEcosystems == nil || st.Coverage.Reasons == nil) {
				t.Fatalf("coverage lists must be [] / {} rather than null: %s", body)
			}
		})
	}
}

func TestOSVStatusReadError(t *testing.T) {
	read := func(context.Context) (osvsnapshot.Status, error) {
		return osvsnapshot.Status{}, errors.New("open /data/osv/status.json: permission denied")
	}
	code, _, body := getOSVStatus(t, osvStatusHandler("local", time.Hour, read, time.Now))
	if code != http.StatusInternalServerError || strings.Contains(body, "/data/osv") {
		t.Fatalf("read error = %d %s; want a 500 without the path", code, body)
	}
}

package cvelist

import (
	"archive/zip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type memStore struct {
	latest  time.Time
	records []Record
}

func (m *memStore) LatestCVEModified(_ context.Context) (time.Time, error) {
	return m.latest, nil
}

func (m *memStore) InsertCVERecords(_ context.Context, records []Record) error {
	m.records = append(m.records, records...)
	return nil
}

func TestSyncLocalMirrorAndDelta(t *testing.T) {
	root := t.TempDir()
	cvesDir := filepath.Join(root, "cves", "2024", "3xxx")
	if err := os.MkdirAll(cvesDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeCVE := func(id, exp, updated string) {
		p := filepath.Join(cvesDir, id+".json")
		body := `{
			"cveMetadata": {"cveId": "` + id + `", "state": "PUBLISHED", "dateUpdated": "` + updated + `"},
			"containers": {
				"adp": [{
					"providerMetadata": {"shortName": "CISA-ADP", "dateUpdated": "` + updated + `"},
					"metrics": [{"other": {"type": "ssvc", "content": {"timestamp": "` + updated + `", "options": [{"Exploitation": "` + exp + `"}]}}}]
				}]
			}
		}`
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeCVE("CVE-2024-3094", "none", "2024-04-01T00:00:00Z")
	writeCVE("CVE-2024-3095", "active", "2024-04-02T00:00:00Z")

	deltaLog := `[
		{"fetchTime": "2024-04-02T01:00:00Z", "new": [{"cveId": "CVE-2024-3095"}], "updated": []},
		{"fetchTime": "2024-04-01T01:00:00Z", "new": [{"cveId": "CVE-2024-3094"}], "updated": []}
	]`
	if err := os.WriteFile(filepath.Join(root, "cves", "deltaLog.json"), []byte(deltaLog), 0o644); err != nil {
		t.Fatal(err)
	}

	store := &memStore{}
	res, err := Sync(context.Background(), store, nil, "file://"+root)
	if err != nil {
		t.Fatalf("initial Sync() error = %v", err)
	}
	if res.Mode != "full" || res.Records != 2 {
		t.Fatalf("initial Sync() = %+v, want full/2", res)
	}

	// Delta sync should pick only CVE-2024-3095 when latest is 2024-04-01T12:00:00Z.
	store.records = nil
	store.latest = time.Date(2024, 4, 1, 12, 0, 0, 0, time.UTC)
	res, err = Sync(context.Background(), store, nil, "file://"+root)
	if err != nil {
		t.Fatalf("delta Sync() error = %v", err)
	}
	if res.Mode != "delta" || res.Records != 1 || store.records[0].CVEID != "CVE-2024-3095" {
		t.Fatalf("delta Sync() = %+v, records = %+v", res, store.records)
	}
}

func TestSyncZipFile(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "cves.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("cves/2025/0xxx/CVE-2025-0001.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`{"cveMetadata":{"cveId":"CVE-2025-0001","state":"PUBLISHED"},"containers":{"cna":{"metrics":[{"cvssV3_1":{"version":"3.1","baseScore":7.5,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}]}}}`))
	_ = zw.Close()
	_ = f.Close()

	store := &memStore{}
	res, err := Sync(context.Background(), store, nil, "file://"+zipPath)
	if err != nil {
		t.Fatalf("Sync() zip error = %v", err)
	}
	if res.Records != 1 || store.records[0].CNACVSS != 7.5 {
		t.Fatalf("Sync() zip = %+v, records = %+v", res, store.records)
	}
}

func TestSyncRefusesHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	_, err := Sync(context.Background(), &memStore{}, srv.Client(), srv.URL+"/cves.zip")
	if err == nil {
		t.Fatal("expected http:// CVELIST_SOURCE to be refused")
	}
}

func TestShouldUseDelta(t *testing.T) {
	now := time.Date(2027, 1, 2, 2, 0, 0, 0, time.UTC)
	delta := "https://example.com/delta_CVEs_at_midnight.zip"

	cases := []struct {
		name     string
		latest   time.Time
		deltaURL string
		want     bool
	}{
		{"zero latest", time.Time{}, delta, false},
		{"missing delta URL", time.Date(2027, 1, 2, 1, 0, 0, 0, time.UTC), "", false},
		{"6h ago across UTC midnight", now.Add(-6 * time.Hour), delta, false},
		{"1s before UTC midnight", time.Date(2027, 1, 1, 23, 59, 59, 0, time.UTC), delta, false},
		{"at UTC midnight", time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC), delta, true},
		{"same UTC day after midnight", time.Date(2027, 1, 2, 1, 30, 0, 0, time.UTC), delta, true},
		{"in the future", now.Add(time.Minute), delta, false},
	}
	for _, tc := range cases {
		if got := shouldUseDelta(tc.latest, now, tc.deltaURL); got != tc.want {
			t.Errorf("%s: shouldUseDelta(%v, %v) = %v, want %v", tc.name, tc.latest, now, got, tc.want)
		}
	}
}

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/docstore"
	s3client "github.com/seebom-labs/bomhort/backend/internal/s3"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoBackfillS3Integrity(t *testing.T) {
	const original = `{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","bom-ref":"rsa","name":"RSA","cryptoProperties":{"assetType":"algorithm"}}]}`
	const changed = `{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","bom-ref":"ecc","name":"ECC","cryptoProperties":{"assetType":"algorithm"}}]}`

	var mu sync.Mutex
	body, etag := original, "original-etag"
	type request struct{ method, path, match string }
	var requests []request
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, request{r.Method, r.URL.Path, r.Header.Get("If-Match")})
		if match := r.Header.Get("If-Match"); match != "" && match != `"`+etag+`"` {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = fmt.Fprint(w, "<Error><Code>PreconditionFailed</Code></Error>")
			return
		}
		w.Header().Set("ETag", `"`+etag+`"`)
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
		if r.Method == http.MethodGet {
			_, _ = fmt.Fprint(w, body)
		}
	}))
	defer server.Close()
	s3c, err := s3client.NewClient([]s3client.BucketConfig{{
		Name: "test-bucket", Endpoint: server.URL, Region: "us-east-1", UsePathStyle: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	setObject := func(content, tag string) {
		mu.Lock()
		defer mu.Unlock()
		body, etag = content, tag
		requests = nil
	}
	checkRequests := func(t *testing.T, match string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(requests) == 0 {
			t.Fatal("no S3 request")
		}
		foundGet := false
		for _, r := range requests {
			if r.path != "/test-bucket/path/source.json" || r.match != match {
				t.Errorf("unexpected S3 request: %+v; expected If-Match %q", r, match)
			}
			foundGet = foundGet || r.method == http.MethodGet
		}
		if !foundGet {
			t.Errorf("no S3 GET: %+v", requests)
		}
	}
	candidate := clickhouse.CryptoBackfillCandidate{
		ID: uuid.New(), Source: "s3://test-bucket/path/source.json", Hash: "original-etag",
	}
	db := &backfillTestDB{candidates: []clickhouse.CryptoBackfillCandidate{candidate}}
	run := func(reinspect bool) error {
		return runCryptoBackfill(context.Background(), db, &config.Config{}, s3c, nil, reinspect)
	}

	if err := run(false); err != nil || db.inserted != 1 || len(db.assets) != 1 || db.assets[0].Name != "RSA" {
		t.Fatalf("initial backfill: inserts %d, assets %+v, error %v", db.inserted, db.assets, err)
	}
	checkRequests(t, `"original-etag"`)
	snapshot, snapshotAt := append(db.assets[:0:0], db.assets...), db.at

	setObject(changed, "changed-etag")
	db.candidates[0].LatestCryptoAt = snapshotAt
	if err := run(true); err == nil || !db.requestedReinspection {
		t.Fatalf("changed object: reinspect %t, error %v", db.requestedReinspection, err)
	}
	checkRequests(t, `"original-etag"`)
	if db.inserted != 1 || !db.at.Equal(snapshotAt) || !reflect.DeepEqual(db.assets, snapshot) {
		t.Fatalf("failed reinspection changed snapshot: inserts %d, time %v, assets %+v", db.inserted, db.at, db.assets)
	}

	setObject(original, "original-etag")
	db.packageRefsErr = errors.New("audit unavailable")
	if err := run(true); err == nil {
		t.Fatal("failed audit accepted")
	}
	checkRequests(t, `"original-etag"`)
	if db.inserted != 1 || !db.at.Equal(snapshotAt) || !reflect.DeepEqual(db.assets, snapshot) {
		t.Fatalf("failed audit changed snapshot: inserts %d, time %v, assets %+v", db.inserted, db.at, db.assets)
	}
	db.packageRefsErr = nil
	setObject(original, "original-etag")
	db.candidates[0].LatestCryptoAt = time.Now().Add(time.Hour).Truncate(time.Millisecond)
	if err := run(true); err != nil || db.inserted != 2 || !db.at.After(db.candidates[0].LatestCryptoAt) || !reflect.DeepEqual(db.assets, snapshot) {
		t.Fatalf("reinspection retry: inserts %d, time %v, assets %+v, error %v", db.inserted, db.at, db.assets, err)
	}
	checkRequests(t, `"original-etag"`)

	for _, stored := range []bool{false, true} {
		t.Run(fmt.Sprintf("sha256_stored_%t", stored), func(t *testing.T) {
			setObject(original, "new-etag")
			candidate.Hash = docstore.SHA256Hex([]byte(original))
			db := &backfillTestDB{candidates: []clickhouse.CryptoBackfillCandidate{candidate}}
			if stored {
				candidate.Hash = "stale-etag"
				db.candidates[0] = candidate
				db.doc = &models.StoredDocument{SHA256Hash: docstore.SHA256Hex([]byte(original))}
			}
			run := func() error {
				return runCryptoBackfill(context.Background(), db, &config.Config{}, s3c, nil, true)
			}
			if err := run(); err != nil || db.inserted != 1 || len(db.assets) != 1 || db.assets[0].Name != "RSA" {
				t.Fatalf("verified SHA-256 backfill: inserts %d, assets %+v, error %v", db.inserted, db.assets, err)
			}
			checkRequests(t, "")
			snapshot, snapshotAt := append(db.assets[:0:0], db.assets...), db.at
			setObject(changed, "other-etag")
			if err := run(); err == nil {
				t.Fatal("changed source passed SHA-256 verification")
			}
			checkRequests(t, "")
			if db.inserted != 1 || !db.at.Equal(snapshotAt) || !reflect.DeepEqual(db.assets, snapshot) {
				t.Fatalf("SHA mismatch changed snapshot: inserts %d, time %v, assets %+v", db.inserted, db.at, db.assets)
			}
		})
	}
}

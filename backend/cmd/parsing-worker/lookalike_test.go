package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/depsdev"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type fakeLookalikePersister struct {
	mu      sync.Mutex
	entries map[string][]string
}

func (f *fakeLookalikePersister) InsertLookalikeCache(_ context.Context, entries map[string][]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.entries == nil {
		f.entries = make(map[string][]string, len(entries))
	}
	for k, v := range entries {
		f.entries[k] = v
	}
	return nil
}

func TestResolveSBOMLookalikesCacheAndBackgroundQueue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"packages":[{"packageKey":{"system":"NPM","name":"lodash"}}]}`))
	}))
	defer srv.Close()

	dd := depsdev.NewResolverWithBaseURL(srv.URL)
	dd.PreloadLookalikeCache(map[string][]string{
		"NPM:reqeusts": {"requests"},
	})

	pkgs := &models.SBOMPackages{
		PackageNames: []string{"reqeusts", "lodahs", "my-private"},
		PackagePURLs: []string{
			"pkg:npm/reqeusts@1.0.0",
			"pkg:npm/lodahs@1.0.0",
			"pkg:npm/%40acme/internal@1.0.0",
		},
	}

	persister := &fakeLookalikePersister{}
	resolveSBOMLookalikes(context.Background(), persister, false, dd, pkgs, []string{"@acme/"})
	WaitLookalikes()

	wantNow := []string{"requests", "", ""}
	if !reflect.DeepEqual(pkgs.LookalikeOf, wantNow) {
		t.Fatalf("LookalikeOf = %#v, want %#v", pkgs.LookalikeOf, wantNow)
	}

	cached, hit := dd.CachedSimilarlyNamedPackages("NPM", "lodahs")
	if !hit || len(cached) != 1 || cached[0] != "lodash" {
		t.Fatalf("expected lodahs to be resolved in background, got (%v, %v)", cached, hit)
	}
	if _, leaked := dd.CachedSimilarlyNamedPackages("NPM", "@acme/internal"); leaked {
		t.Fatal("private package must not be sent to external deps.dev lookalike lookup")
	}

	persister.mu.Lock()
	defer persister.mu.Unlock()
	if got := persister.entries["npm:lodahs"]; len(got) != 1 || got[0] != "lodash" {
		t.Fatalf("persisted entries = %#v, want npm:lodahs=[lodash]", persister.entries)
	}
}

func TestResolveSBOMLookalikesRespectsSkipFlag(t *testing.T) {
	dd := depsdev.NewResolver()
	dd.PreloadLookalikeCache(map[string][]string{"npm:lodahs": {"lodash"}})
	pkgs := &models.SBOMPackages{
		PackageNames: []string{"lodahs"},
		PackagePURLs: []string{"pkg:npm/lodahs@1.0.0"},
	}

	resolveSBOMLookalikes(context.Background(), nil, true, dd, pkgs, nil)
	if len(pkgs.LookalikeOf) != 1 || pkgs.LookalikeOf[0] != "" {
		t.Fatalf("expected empty lookalike slice when skipped, got %#v", pkgs.LookalikeOf)
	}
}

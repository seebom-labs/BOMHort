package npm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
)

func TestRegistryHashes(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/lodash/4.17.21":
			// sha512 of "x" would not matter; the SRI value is base64 of bytes 0x01 0x02 0xff.
			_, _ = w.Write([]byte(`{"license":"MIT","dist":{"integrity":"sha512-AQL/","shasum":"ABCDEF"}}`))
		case "/badsri/1.0.0":
			_, _ = w.Write([]byte(`{"dist":{"integrity":"sha512-!!! nodash sha256-AQ=="}}`))
		case "/nodist/1.0.0":
			_, _ = w.Write([]byte(`{"license":"MIT"}`))
		case "/flaky/1.0.0":
			if calls.Load() == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"dist":{"shasum":"aa"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	ctx := context.Background()

	t.Run("publishes integrity and shasum", func(t *testing.T) {
		r := NewResolverWithRegistry(srv.URL)
		got, handled, definite := r.RegistryHashes(ctx, "pkg:npm/lodash@4.17.21")
		want := []string{"sha512:0102ff", "sha1:abcdef"}
		if !handled || !definite || !reflect.DeepEqual(got, want) {
			t.Errorf("got (%v, %v, %v), want (%v, true, true)", got, handled, definite, want)
		}
	})

	t.Run("skips malformed SRI entries", func(t *testing.T) {
		r := NewResolverWithRegistry(srv.URL)
		got, _, definite := r.RegistryHashes(ctx, "pkg:npm/badsri@1.0.0")
		if !definite || !reflect.DeepEqual(got, []string{"sha256:01"}) {
			t.Errorf("got (%v, %v), want ([sha256:01], true)", got, definite)
		}
	})

	t.Run("cached per version", func(t *testing.T) {
		r := NewResolverWithRegistry(srv.URL)
		before := calls.Load()
		r.RegistryHashes(ctx, "pkg:npm/lodash@4.17.21")
		r.RegistryHashes(ctx, "pkg:npm/lodash@4.17.21")
		if n := calls.Load() - before; n != 1 {
			t.Errorf("registry called %d times, want 1", n)
		}
	})

	t.Run("manifest without dist is a definite empty answer", func(t *testing.T) {
		r := NewResolverWithRegistry(srv.URL)
		got, handled, definite := r.RegistryHashes(ctx, "pkg:npm/nodist@1.0.0")
		if !handled || !definite || len(got) != 0 {
			t.Errorf("got (%v, %v, %v), want ([], true, true)", got, handled, definite)
		}
	})

	t.Run("unknown version is not definite", func(t *testing.T) {
		r := NewResolverWithRegistry(srv.URL)
		_, handled, definite := r.RegistryHashes(ctx, "pkg:npm/missing@1.0.0")
		if !handled || definite {
			t.Errorf("got handled=%v definite=%v, want true, false", handled, definite)
		}
	})

	t.Run("versionless purl is not checked", func(t *testing.T) {
		r := NewResolverWithRegistry(srv.URL)
		before := calls.Load()
		_, handled, definite := r.RegistryHashes(ctx, "pkg:npm/lodash")
		if !handled || definite || calls.Load() != before {
			t.Errorf("versionless purl must not be looked up (handled=%v definite=%v)", handled, definite)
		}
	})

	t.Run("other ecosystems are not handled", func(t *testing.T) {
		r := NewResolverWithRegistry(srv.URL)
		if _, handled, _ := r.RegistryHashes(ctx, "pkg:pypi/requests@2.0"); handled {
			t.Error("pypi purl must not be handled by npm")
		}
	})

	t.Run("transient failure is retried", func(t *testing.T) {
		calls.Store(0)
		r := NewResolverWithRegistry(srv.URL)
		if _, _, definite := r.RegistryHashes(ctx, "pkg:npm/flaky@1.0.0"); definite {
			t.Fatal("503 must not be a definite answer")
		}
		got, _, definite := r.RegistryHashes(ctx, "pkg:npm/flaky@1.0.0")
		if !definite || !reflect.DeepEqual(got, []string{"sha1:aa"}) {
			t.Errorf("retry got (%v, %v), want ([sha1:aa], true)", got, definite)
		}
	})
}

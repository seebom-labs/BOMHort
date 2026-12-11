package pypi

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
		case "/requests/2.31.0/json":
			_, _ = w.Write([]byte(`{"info":{},"urls":[
				{"filename":"requests-2.31.0.whl","digests":{"sha256":"AA","md5":"bb","blake2b_256":"cc"}},
				{"filename":"requests-2.31.0.tar.gz","digests":{"sha256":"dd"}}]}`))
		case "/nofiles/1.0/json":
			_, _ = w.Write([]byte(`{"info":{},"urls":[]}`))
		case "/flaky/1.0/json":
			if calls.Load() == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte(`{"urls":[{"digests":{"sha256":"ee"}}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	ctx := context.Background()

	t.Run("every release file's digests", func(t *testing.T) {
		r := NewResolverWithBaseURL(srv.URL)
		got, handled, definite := r.RegistryHashes(ctx, "pkg:pypi/requests@2.31.0")
		want := []string{"md5:bb", "sha256:aa", "sha256:dd"}
		if !handled || !definite || !reflect.DeepEqual(got, want) {
			t.Errorf("got (%v, %v, %v), want (%v, true, true)", got, handled, definite, want)
		}
	})

	t.Run("cached per version", func(t *testing.T) {
		r := NewResolverWithBaseURL(srv.URL)
		before := calls.Load()
		r.RegistryHashes(ctx, "pkg:pypi/requests@2.31.0")
		r.RegistryHashes(ctx, "pkg:pypi/requests@2.31.0")
		if n := calls.Load() - before; n != 1 {
			t.Errorf("index called %d times, want 1", n)
		}
	})

	t.Run("release without files is a definite empty answer", func(t *testing.T) {
		r := NewResolverWithBaseURL(srv.URL)
		got, handled, definite := r.RegistryHashes(ctx, "pkg:pypi/nofiles@1.0")
		if !handled || !definite || len(got) != 0 {
			t.Errorf("got (%v, %v, %v), want ([], true, true)", got, handled, definite)
		}
	})

	t.Run("unknown release is not definite", func(t *testing.T) {
		r := NewResolverWithBaseURL(srv.URL)
		if _, handled, definite := r.RegistryHashes(ctx, "pkg:pypi/missing@1.0"); !handled || definite {
			t.Errorf("got handled=%v definite=%v, want true, false", handled, definite)
		}
	})

	t.Run("versionless purl is not checked", func(t *testing.T) {
		r := NewResolverWithBaseURL(srv.URL)
		before := calls.Load()
		if _, handled, definite := r.RegistryHashes(ctx, "pkg:pypi/requests"); !handled || definite || calls.Load() != before {
			t.Errorf("versionless purl must not be looked up (handled=%v definite=%v)", handled, definite)
		}
	})

	t.Run("other ecosystems are not handled", func(t *testing.T) {
		r := NewResolverWithBaseURL(srv.URL)
		if _, handled, _ := r.RegistryHashes(ctx, "pkg:npm/lodash@1.0.0"); handled {
			t.Error("npm purl must not be handled by pypi")
		}
	})

	t.Run("transient failure is retried", func(t *testing.T) {
		calls.Store(0)
		r := NewResolverWithBaseURL(srv.URL)
		if _, _, definite := r.RegistryHashes(ctx, "pkg:pypi/flaky@1.0"); definite {
			t.Fatal("502 must not be a definite answer")
		}
		if got, _, definite := r.RegistryHashes(ctx, "pkg:pypi/flaky@1.0"); !definite || !reflect.DeepEqual(got, []string{"sha256:ee"}) {
			t.Errorf("retry got (%v, %v), want ([sha256:ee], true)", got, definite)
		}
	})
}

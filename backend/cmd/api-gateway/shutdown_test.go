package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type inMemoryListener struct {
	connections chan net.Conn
	closed      chan struct{}
	once        sync.Once
}

type inMemoryAddr string

func (a inMemoryAddr) Network() string { return "in-memory" }
func (a inMemoryAddr) String() string  { return string(a) }

func newInMemoryListener() *inMemoryListener {
	return &inMemoryListener{connections: make(chan net.Conn, 16), closed: make(chan struct{})}
}

func (l *inMemoryListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.connections:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *inMemoryListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *inMemoryListener) Addr() net.Addr { return inMemoryAddr("test-listener") }

func (l *inMemoryListener) dialContext(ctx context.Context) (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	clientConn, serverConn := net.Pipe()
	select {
	case l.connections <- serverConn:
		return clientConn, nil
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, ctx.Err()
	case <-l.closed:
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, net.ErrClosed
	}
}

func startTestHTTPServer(t *testing.T, handler http.Handler, shutdownTimeout, cleanupTimeout time.Duration) (*http.Server, *http.Client, chan os.Signal, <-chan error) {
	t.Helper()
	listener := newInMemoryListener()
	srv := &http.Server{Handler: handler}
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() {
		done <- serveHTTPWithSignals(srv, listener, stop, shutdownTimeout, cleanupTimeout)
	}()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return listener.dialContext(ctx)
	}}}
	return srv, client, stop, done
}

func TestServerGracefulShutdownUsesSignalPath(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	shutdownStarted := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("slow-completed"))
	})
	srv, client, stop, done := startTestHTTPServer(t, mux, 2*time.Second, time.Second)
	srv.RegisterOnShutdown(func() { close(shutdownStarted) })

	clientResult := make(chan struct {
		body string
		err  error
	}, 1)
	go func() {
		resp, err := client.Get("http://bomhort.test/slow")
		if err != nil {
			clientResult <- struct {
				body string
				err  error
			}{err: err}
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		clientResult <- struct {
			body string
			err  error
		}{body: string(body), err: err}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		select {
		case result := <-clientResult:
			t.Fatalf("request did not reach the handler; client result: body=%q err=%v", result.body, result.err)
		default:
		}
		select {
		case err := <-done:
			t.Fatalf("request did not reach handler; server stopped: %v", err)
		default:
			t.Fatal("request did not reach the handler")
		}
	}

	stop <- syscall.SIGTERM
	select {
	case <-shutdownStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("SIGTERM did not initiate the production shutdown path")
	}
	close(release)

	select {
	case result := <-clientResult:
		if result.err != nil || result.body != "slow-completed" {
			t.Fatalf("in-flight request result = (%q, %v)", result.body, result.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight request did not finish during graceful shutdown")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop after signal")
	}
	if _, err := client.Get("http://bomhort.test/slow"); err == nil {
		t.Fatal("new request succeeded after shutdown")
	}
}

type cancelingEnqueueStore struct {
	fakeUploadStore
	enqueueStarted chan struct{}
}

func (s *cancelingEnqueueStore) EnqueueJobs(ctx context.Context, _ []models.IngestionJob) error {
	close(s.enqueueStarted)
	<-ctx.Done()
	return ctx.Err()
}

type cleanupTrackingS3Store struct {
	fakeS3Store
	cleanupDone chan struct{}
}

func (s *cleanupTrackingS3Store) RemoveObject(ctx context.Context, bucket, key string) error {
	err := s.fakeS3Store.RemoveObject(ctx, bucket, key)
	close(s.cleanupDone)
	return err
}

func TestForcedShutdownWaitsForUploadRollback(t *testing.T) {
	cfg := testUploadConfig(t)
	store := &cancelingEnqueueStore{enqueueStarted: make(chan struct{})}
	s3Store := &cleanupTrackingS3Store{cleanupDone: make(chan struct{})}
	handler := uploadHandler(uploadDeps{
		cfg:        cfg,
		store:      store,
		s3Store:    s3Store,
		pushBucket: config.S3BucketConfig{Name: "push-bucket"},
		useS3Push:  true,
	})
	_, client, stop, done := startTestHTTPServer(t, handler, 100*time.Millisecond, 2*time.Second)

	clientResult := make(chan error, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, "http://bomhort.test/api/v1/sboms/upload", strings.NewReader(`{"spdxVersion":"SPDX-2.3"}`))
		if err != nil {
			clientResult <- err
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Filename", "app.spdx.json")
		resp, err := client.Do(req)
		if err != nil {
			clientResult <- err
			return
		}
		defer resp.Body.Close()
		clientResult <- errors.New("upload unexpectedly returned a response before forced close")
	}()

	select {
	case <-store.enqueueStarted:
	case <-time.After(3 * time.Second):
		select {
		case err := <-clientResult:
			t.Fatalf("upload did not reach enqueue; client result: %v", err)
		default:
		}
		select {
		case err := <-done:
			t.Fatalf("upload did not reach enqueue; server stopped: %v", err)
		default:
			t.Fatal("upload did not reach ClickHouse enqueue after persisting its object")
		}
	}
	if len(s3Store.puts) != 1 {
		t.Fatalf("persisted S3 objects = %d, want 1 before shutdown", len(s3Store.puts))
	}

	stop <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server shutdown: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("server did not finish bounded handler cleanup after forced close")
	}

	select {
	case <-s3Store.cleanupDone:
	default:
		t.Fatal("server returned before the in-flight upload removed its orphaned S3 object")
	}
	if len(s3Store.removedKeys) != 1 {
		t.Fatalf("S3 rollback calls = %d, want 1", len(s3Store.removedKeys))
	}
	select {
	case <-clientResult:
	case <-time.After(time.Second):
		t.Fatal("client request did not terminate after server close")
	}
}

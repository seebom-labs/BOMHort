package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// handlerCleanupTimeout bounds how long the process waits for handlers to
// finish rollback and other cleanup after forced connection closure.
const handlerCleanupTimeout = 15 * time.Second

type activeHandlerTracker struct {
	next http.Handler

	mu     sync.Mutex
	active int
	idle   chan struct{}
}

func trackActiveHandlers(next http.Handler) *activeHandlerTracker {
	idle := make(chan struct{})
	close(idle)
	return &activeHandlerTracker{next: next, idle: idle}
}

func (t *activeHandlerTracker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	if t.active == 0 {
		t.idle = make(chan struct{})
	}
	t.active++
	t.mu.Unlock()

	defer func() {
		t.mu.Lock()
		t.active--
		if t.active == 0 {
			close(t.idle)
		}
		t.mu.Unlock()
	}()
	t.next.ServeHTTP(w, r)
}

func (t *activeHandlerTracker) wait(ctx context.Context) error {
	t.mu.Lock()
	idle := t.idle
	t.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// serveHTTPWithSignals is the production server lifecycle. It gracefully
// drains handlers on SIGTERM/SIGINT; if the graceful deadline expires, it
// force-closes connections and still gives active handlers a bounded window
// to finish request-scoped cleanup before returning to main (and closing
// ClickHouse).
func serveHTTPWithSignals(srv *http.Server, listener net.Listener, stop <-chan os.Signal, shutdownTimeout, cleanupTimeout time.Duration) error {
	tracker := trackActiveHandlers(srv.Handler)
	srv.Handler = tracker

	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(listener) }()

	select {
	case err := <-serveDone:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = srv.Close()
			waitCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
			defer cancel()
			if waitErr := tracker.wait(waitCtx); waitErr != nil {
				return errors.Join(err, waitErr)
			}
			return err
		}
		return nil
	case sig := <-stop:
		log.Printf("Received signal %v, initiating graceful shutdown (deadline: %v)...", sig, shutdownTimeout)
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), shutdownTimeout)
	shutdownErr := srv.Shutdown(shutdownCtx)
	cancelShutdown()
	if shutdownErr != nil {
		log.Printf("Graceful shutdown deadline reached: %v; force-closing active connections", shutdownErr)
		if err := srv.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("Force-closing HTTP server: %v", err)
		}
	}

	// Ensure Serve has stopped accepting connections before waiting for the
	// tracker to become idle, so the active count cannot grow after observation.
	select {
	case <-serveDone:
	case <-time.After(cleanupTimeout):
		return errors.New("HTTP server did not stop accepting connections after shutdown")
	}

	cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancelCleanup()
	if err := tracker.wait(cleanupCtx); err != nil {
		log.Printf("Timed out waiting for in-flight handler cleanup: %v", err)
		return err
	}
	log.Println("API Gateway stopped; in-flight handler cleanup completed")
	return nil
}

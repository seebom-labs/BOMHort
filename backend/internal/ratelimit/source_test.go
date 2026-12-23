package ratelimit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestSource_PausesAfterThreeFailuresAndResumesOnSuccess(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	src := NewSource(1000, 100)
	src.now = func() time.Time { return now }

	var status atomic.Int32
	status.Store(http.StatusServiceUnavailable)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	client := srv.Client()
	for i := 0; i < 10; i++ {
		if err := src.Wait(context.Background()); err != nil {
			continue
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
		resp, err := src.Do(client, req)
		if err == nil {
			resp.Body.Close()
		}
	}
	if got := hits.Load(); got != DefaultFailureThreshold {
		t.Fatalf("hits during outage = %d, want %d", got, DefaultFailureThreshold)
	}

	// While paused, Wait returns ErrPaused immediately.
	if err := src.Wait(context.Background()); !errors.Is(err, ErrPaused) {
		t.Fatalf("Wait while paused = %v, want ErrPaused", err)
	}

	// Advance past the pause; one probe that still fails re-arms the pause.
	now = now.Add(DefaultPauseDuration + time.Second)
	if err := src.Wait(context.Background()); err != nil {
		t.Fatalf("Wait after pause expired = %v, want nil", err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, _ := src.Do(client, req)
	resp.Body.Close()
	if err := src.Wait(context.Background()); !errors.Is(err, ErrPaused) {
		t.Fatalf("Wait after failed probe = %v, want ErrPaused", err)
	}

	// Advance again and have the registry recover; subsequent calls resume.
	status.Store(http.StatusOK)
	now = now.Add(DefaultPauseDuration + time.Second)
	if err := src.Wait(context.Background()); err != nil {
		t.Fatalf("Wait before recovery probe = %v, want nil", err)
	}
	req, _ = http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, _ = src.Do(client, req)
	resp.Body.Close()
	if err := src.Wait(context.Background()); err != nil {
		t.Fatalf("Wait after recovery = %v, want nil", err)
	}
}

func TestSource_HonoursRetryAfterCappedAndIgnoresCancellation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	src := NewSource(1000, 100)
	src.now = func() time.Time { return now }

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600") // 1 hour, should cap at 10m
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	// Caller cancellation does not trip the circuit.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(cancelCtx, http.MethodGet, srv.URL, nil)
	_, _ = src.Do(srv.Client(), req)
	if err := src.Wait(context.Background()); err != nil {
		t.Fatalf("Wait after caller cancellation = %v, want nil", err)
	}

	// A single 429 with Retry-After pauses immediately, capped at MaxRetryAfter.
	req, _ = http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, err := src.Do(srv.Client(), req)
	if err != nil {
		t.Fatalf("Do(429) err = %v", err)
	}
	resp.Body.Close()

	now = now.Add(MaxRetryAfter - time.Second)
	if err := src.Wait(context.Background()); !errors.Is(err, ErrPaused) {
		t.Fatalf("Wait just before MaxRetryAfter = %v, want ErrPaused", err)
	}
	now = now.Add(2 * time.Second)
	if err := src.Wait(context.Background()); err != nil {
		t.Fatalf("Wait after MaxRetryAfter = %v, want nil", err)
	}
}

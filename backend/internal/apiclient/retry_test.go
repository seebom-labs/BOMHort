package apiclient

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fastClient shrinks the retry backoff so these tests assert behavior rather
// than waiting out real exponential delays.
func fastClient(t *testing.T, h http.Handler) *Client {
	t.Helper()
	c, _ := newTestClient(t, h, Options{})
	c.retryBaseDelay = time.Millisecond
	return c
}

// Transient upstream failures are retried: the MCP server should not turn a
// momentary 502 from the gateway into a failed tool call.
func TestGetRetriesTransientFailures(t *testing.T) {
	var calls atomic.Int32
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"data":[],"total":0}`))
	}))

	if _, err := c.ListProjects(context.Background(), 0, 0, "", ""); err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("calls = %d, want 3 (two failures then success)", got)
	}
}

// 429 is retried and Retry-After is honoured (here 0, so the test stays fast).
func TestGetRetriesTooManyRequests(t *testing.T) {
	var calls atomic.Int32
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"data":[],"total":0}`))
	}))

	if _, err := c.ListProjects(context.Background(), 0, 0, "", ""); err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("calls = %d, want 2", got)
	}
}

// The retry set is deliberately narrow: a decided answer such as 404 or 500 is
// returned at once, not repeated.
func TestGetDoesNotRetryDecidedAnswers(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				http.Error(w, "nope", status)
			}))

			err := c.Health(context.Background())
			var se *StatusError
			if !errors.As(err, &se) || se.StatusCode != status {
				t.Fatalf("err = %v, want StatusError %d", err, status)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("calls = %d, want 1", got)
			}
		})
	}
}

func TestGetGivesUpAfterMaxAttempts(t *testing.T) {
	var calls atomic.Int32
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))

	err := c.Health(context.Background())
	var se *StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusBadGateway {
		t.Fatalf("err = %v, want StatusError 502", err)
	}
	if got, want := calls.Load(), int32(c.maxAttempts); got != want {
		t.Fatalf("calls = %d, want %d", got, want)
	}
}

// A cancelled caller must not be kept alive by a pending retry.
func TestRetryStopsWhenContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		cancel()
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))

	err := c.Health(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls = %d, want 1", got)
	}
}

func TestHeadRetriesTransientFailures(t *testing.T) {
	var calls atomic.Int32
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	ok, err := c.CheckImage(context.Background(), "sha256:"+strings.Repeat("a", 64))
	if err != nil || !ok {
		t.Fatalf("CheckImage = %v, %v; want true, nil", ok, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("calls = %d, want 2", got)
	}
}

// A runaway body fails closed instead of being decoded into the process.
func TestGetRejectsOversizedResponse(t *testing.T) {
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[` + strings.Repeat("1,", 100) + `1]}`))
	}))
	c.maxResponseBody = 32

	err := c.Health(context.Background())
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", err)
	}
}

func TestParseRetryAfter(t *testing.T) {
	if got := parseRetryAfter("120"); got != 120*time.Second {
		t.Errorf("seconds form = %v, want 2m", got)
	}
	if got := parseRetryAfter(""); got != 0 {
		t.Errorf("empty = %v, want 0", got)
	}
	if got := parseRetryAfter("not-a-date"); got != 0 {
		t.Errorf("garbage = %v, want 0", got)
	}
	past := time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(past); got != 0 {
		t.Errorf("past HTTP date = %v, want 0", got)
	}
	future := time.Now().Add(30 * time.Second).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(future); got <= 0 || got > 30*time.Second {
		t.Errorf("future HTTP date = %v, want (0, 30s]", got)
	}
}

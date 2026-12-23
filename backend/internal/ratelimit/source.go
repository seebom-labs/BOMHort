package ratelimit

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultFailureThreshold is how many consecutive registry failures trip the pause.
	DefaultFailureThreshold = 3
	// DefaultPauseDuration is how long lookups pause after tripping the threshold.
	DefaultPauseDuration = time.Minute
	// MaxRetryAfter caps honoured Retry-After delays from 429 responses.
	MaxRetryAfter = 10 * time.Minute
)

// ErrPaused is returned by Source.Wait while lookups to a failing registry are paused.
var ErrPaused = errors.New("registry lookups paused after consecutive failures")

// Source wraps a TokenBucket with consecutive-failure backoff and Retry-After handling.
type Source struct {
	bucket *TokenBucket

	mu          sync.Mutex
	failures    int
	pausedUntil time.Time
	now         func() time.Time
}

// NewSource creates a rate-limited registry source with failure backoff.
func NewSource(rate float64, burst int) *Source {
	return &Source{
		bucket: NewTokenBucket(rate, burst),
		now:    time.Now,
	}
}

// Wait returns ErrPaused immediately while the source is paused, or waits for a token.
func (s *Source) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	paused := !s.pausedUntil.IsZero() && s.now().Before(s.pausedUntil)
	s.mu.Unlock()
	if paused {
		return ErrPaused
	}
	return s.bucket.Wait(ctx)
}

// Do executes req using client and updates the source's failure/pause state.
func (s *Source) Do(client *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := client.Do(req)
	s.record(req.Context(), resp, err)
	return resp, err
}

func (s *Source) record(ctx context.Context, resp *http.Response, err error) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	if err != nil {
		// Caller cancellation is not a registry failure.
		if ctx.Err() != nil {
			return
		}
		s.failures++
		if s.failures >= DefaultFailureThreshold {
			s.pausedUntil = now.Add(DefaultPauseDuration)
		}
		return
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		s.failures++
		if d, ok := parseRetryAfter(resp.Header.Get("Retry-After"), now); ok {
			if d > MaxRetryAfter {
				d = MaxRetryAfter
			}
			s.pausedUntil = now.Add(d)
			return
		}
		if s.failures >= DefaultFailureThreshold {
			s.pausedUntil = now.Add(DefaultPauseDuration)
		}
		return
	}

	if resp.StatusCode >= 500 && resp.StatusCode <= 599 {
		s.failures++
		if s.failures >= DefaultFailureThreshold {
			s.pausedUntil = now.Add(DefaultPauseDuration)
		}
		return
	}

	s.failures = 0
	s.pausedUntil = time.Time{}
}

func parseRetryAfter(header string, now time.Time) (time.Duration, bool) {
	h := strings.TrimSpace(header)
	if h == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(h); err == nil {
		if secs <= 0 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(h); err == nil {
		d := t.Sub(now)
		if d <= 0 {
			return 0, false
		}
		return d, true
	}
	return 0, false
}

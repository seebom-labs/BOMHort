package enrichmentprobe

import (
	"sync"
	"time"
)

// SignalState describes the evaluation status of a single enrichment record.
type SignalState string

const (
	StateOK            SignalState = "ok"
	StateStale         SignalState = "stale"
	StateNotEvaluated  SignalState = "not_evaluated"
	StateRateLimited   SignalState = "rate_limited"
	StateFailed        SignalState = "failed"
	StateBlockedSSRF   SignalState = "blocked_ssrf"
	StateNoRecord      SignalState = "no_record"
	StateUnsupported   SignalState = "unsupported"
	StatePrivate       SignalState = "private"
	StateNotApplicable SignalState = "not_applicable"
)

// CacheEntry stores a single definite enrichment result with its original
// capture timestamp so TTL expiration never loses true age.
type CacheEntry struct {
	Key       string
	Source    string
	State     SignalState
	Reason    string
	Data      PackageFacts
	FetchedAt time.Time
}

// CanCache reports whether state represents a definite upstream outcome.
// Transient failures (429, 5xx, timeout, SSRF blocks) must never enter
// persistent caches (#481).
func (s SignalState) CanCache() bool {
	switch s {
	case StateOK, StateNoRecord, StateUnsupported:
		return true
	default:
		return false
	}
}

// TTLCache provides concurrency-safe, anti-poisoning in-memory caching with
// per-entry timestamps and dirty-key tracking for delta persistence.
type TTLCache struct {
	mu      sync.RWMutex
	ttl     time.Duration
	entries map[string]CacheEntry
	dirty   map[string]struct{}
}

// NewTTLCache creates a cache whose entries transition from ok to stale once
// age exceeds ttl (non-positive ttl disables staleness checks).
func NewTTLCache(ttl time.Duration) *TTLCache {
	return &TTLCache{
		ttl:     ttl,
		entries: make(map[string]CacheEntry),
		dirty:   make(map[string]struct{}),
	}
}

// Get looks up key at time now. If the cached entry exists and exceeds ttl, it
// returns the stored entry with State set to StateStale and stale=true while
// keeping entry.FetchedAt unchanged.
func (c *TTLCache) Get(key string, now time.Time) (entry CacheEntry, found bool, stale bool) {
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		return CacheEntry{}, false, false
	}
	if c.ttl > 0 && !entry.FetchedAt.IsZero() && now.Sub(entry.FetchedAt) > c.ttl {
		entry.State = StateStale
		return entry, true, true
	}
	return entry, true, false
}

// Put stores entry only when entry.State.CanCache() is true and marks key dirty.
// Transient states are rejected so failures never poison future SBOM runs.
func (c *TTLCache) Put(entry CacheEntry) bool {
	if entry.Key == "" || !entry.State.CanCache() {
		return false
	}
	c.mu.Lock()
	c.entries[entry.Key] = entry
	c.dirty[entry.Key] = struct{}{}
	c.mu.Unlock()
	return true
}

// Preload seeds historical entries without marking them dirty, so unchanged
// records are never needlessly re-written with reset timestamps.
func (c *TTLCache) Preload(entries []CacheEntry) int {
	loaded := 0
	c.mu.Lock()
	for _, entry := range entries {
		if entry.Key == "" || !entry.State.CanCache() {
			continue
		}
		c.entries[entry.Key] = entry
		loaded++
	}
	c.mu.Unlock()
	return loaded
}

// DirtyEntries returns only entries inserted or updated since the last MarkClean,
// preserving each entry's original FetchedAt timestamp.
func (c *TTLCache) DirtyEntries() []CacheEntry {
	c.mu.RLock()
	out := make([]CacheEntry, 0, len(c.dirty))
	for key := range c.dirty {
		if e, ok := c.entries[key]; ok {
			out = append(out, e)
		}
	}
	c.mu.RUnlock()
	return out
}

// MarkClean clears dirty tracking for keys successfully persisted.
func (c *TTLCache) MarkClean(keys []string) {
	c.mu.Lock()
	for _, k := range keys {
		delete(c.dirty, k)
	}
	c.mu.Unlock()
}

// RateLimitTracker records per-source Retry-After deadlines without sleeping.
type RateLimitTracker struct {
	mu        sync.RWMutex
	deadlines map[string]time.Time
}

// NewRateLimitTracker constructs a per-source deadline tracker.
func NewRateLimitTracker() *RateLimitTracker {
	return &RateLimitTracker{deadlines: make(map[string]time.Time)}
}

// SetDeadline stores a backoff deadline for source if later than any existing one.
func (r *RateLimitTracker) SetDeadline(source string, until time.Time) {
	if source == "" || until.IsZero() {
		return
	}
	r.mu.Lock()
	if cur, ok := r.deadlines[source]; !ok || until.After(cur) {
		r.deadlines[source] = until
	}
	r.mu.Unlock()
}

// Limited reports whether source is currently cooling down at time now.
func (r *RateLimitTracker) Limited(source string, now time.Time) (time.Time, bool) {
	r.mu.RLock()
	until, ok := r.deadlines[source]
	r.mu.RUnlock()
	if !ok || !until.After(now) {
		return time.Time{}, false
	}
	return until, true
}

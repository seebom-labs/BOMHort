package notify

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	defaultHTTPTimeout    = 10 * time.Second
	defaultMaxRetries     = 3
	defaultInitialBackoff = 500 * time.Millisecond
	defaultMaxBackoff     = 10 * time.Second
	defaultMaxDedupKeys   = 10000
	maxResponseDrainBytes = 4096
)

// DispatcherOptions configures a Dispatcher.
type DispatcherOptions struct {
	HTTPClient     *http.Client
	MaxRetries     int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	ForceDryRun    bool
	MaxDedupKeys   int
	Logger         func(format string, args ...any)
	// Sleep overrides backoff waiting (for deterministic unit tests).
	Sleep func(ctx context.Context, d time.Duration) error
}

// DispatchResult summarises what happened during a Dispatch call.
type DispatchResult struct {
	Matched      int
	Delivered    int
	DryRun       int
	Deduplicated int
	Failed       int
	Errors       []error
}

// Dispatcher evaluates events against the current RuleSet, deduplicates per
// (subject, target), and delivers payloads with exponential backoff retries.
type Dispatcher struct {
	rules          func() *RuleSet
	client         *http.Client
	maxRetries     int
	initialBackoff time.Duration
	maxBackoff     time.Duration
	forceDryRun    bool
	logger         func(format string, args ...any)
	sleep          func(ctx context.Context, d time.Duration) error

	mu         sync.Mutex
	dedupSet   map[string]struct{}
	dedupOrder []string
	maxDedup   int
}

// NewDispatcher constructs a Dispatcher backed by the provided RuleSet getter.
func NewDispatcher(rules func() *RuleSet, opts DispatcherOptions) *Dispatcher {
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: defaultHTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				// Never follow redirects on outbound POST webhooks so
				// signatures and webhook URLs cannot be leaked across hosts.
				return http.ErrUseLastResponse
			},
		}
	}
	maxRetries := opts.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	} else if maxRetries == 0 && opts.InitialBackoff == 0 && opts.Sleep == nil {
		maxRetries = defaultMaxRetries
	}
	initialBackoff := opts.InitialBackoff
	if initialBackoff <= 0 {
		initialBackoff = defaultInitialBackoff
	}
	maxBackoff := opts.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultMaxBackoff
	}
	maxDedup := opts.MaxDedupKeys
	if maxDedup <= 0 {
		maxDedup = defaultMaxDedupKeys
	}
	logger := opts.Logger
	if logger == nil {
		logger = log.Printf
	}
	sleepFn := opts.Sleep
	if sleepFn == nil {
		sleepFn = sleepContext
	}
	return &Dispatcher{
		rules:          rules,
		client:         client,
		maxRetries:     maxRetries,
		initialBackoff: initialBackoff,
		maxBackoff:     maxBackoff,
		forceDryRun:    opts.ForceDryRun,
		logger:         logger,
		sleep:          sleepFn,
		dedupSet:       make(map[string]struct{}),
		maxDedup:       maxDedup,
	}
}

// Dispatch evaluates every event against the active ruleset and delivers at
// most one message per (subject, target) pair.
func (d *Dispatcher) Dispatch(ctx context.Context, events []Event) DispatchResult {
	var res DispatchResult
	if d == nil || d.rules == nil || len(events) == 0 {
		return res
	}
	rs := d.rules()
	if rs == nil || len(rs.Rules) == 0 {
		return res
	}

	// Track per-batch dedup keys as well so a failed attempt doesn't emit twice
	// within the same batch.
	batchSeen := make(map[string]bool)

	for _, ev := range events {
		dedupSubject := ev.DedupKey()
		for _, rule := range rs.Rules {
			if !rule.Events[ev.Type] || !rule.Filter.matches(ev) {
				continue
			}
			for _, target := range rule.Targets {
				key := dedupSubject + "\x00" + target.Identity
				if batchSeen[key] || d.alreadyDelivered(key) {
					res.Deduplicated++
					continue
				}
				batchSeen[key] = true
				res.Matched++

				body, err := BuildPayload(rule.Name, ev, target.Type)
				if err != nil {
					res.Failed++
					res.Errors = append(res.Errors, fmt.Errorf("rule %q target %q: build payload: %w", rule.Name, target.Name, err))
					d.logger("WARNING: notification payload error (rule=%q target=%q event=%q): %v", rule.Name, target.Name, ev.Type, err)
					continue
				}

				if d.forceDryRun || rs.DryRun || rule.DryRun {
					res.DryRun++
					d.markDelivered(key)
					d.logger("INFO: notification dry-run (rule=%q event=%q target=%q type=%s bytes=%d subject=%q)",
						rule.Name, ev.Type, target.Name, target.Type, len(body), dedupSubject)
					continue
				}

				if err := d.sendWithRetry(ctx, rule.Name, ev.Type, target, body); err != nil {
					res.Failed++
					res.Errors = append(res.Errors, err)
					d.logger("WARNING: notification delivery failed (rule=%q event=%q target=%q type=%s): %v",
						rule.Name, ev.Type, target.Name, target.Type, err)
					continue
				}
				d.markDelivered(key)
				res.Delivered++
			}
		}
	}
	return res
}

func (d *Dispatcher) alreadyDelivered(key string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.dedupSet[key]
	return ok
}

func (d *Dispatcher) markDelivered(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.dedupSet[key]; ok {
		return
	}
	if len(d.dedupOrder) >= d.maxDedup {
		evict := d.dedupOrder[0]
		d.dedupOrder = d.dedupOrder[1:]
		delete(d.dedupSet, evict)
	}
	d.dedupSet[key] = struct{}{}
	d.dedupOrder = append(d.dedupOrder, key)
}

func (d *Dispatcher) sendWithRetry(ctx context.Context, ruleName string, evType EventType, target resolvedTarget, body []byte) error {
	deliveryID := uuid.NewString()
	var lastErr error
	backoff := d.initialBackoff

	for attempt := 0; attempt <= d.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("rule %q target %q: %w", ruleName, target.Name, err)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.URL, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("rule %q target %q: create request: %w", ruleName, target.Name, err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "BOMHort-Notifier")
		req.Header.Set("X-BOMHort-Event", string(evType))
		req.Header.Set("X-BOMHort-Delivery", deliveryID)
		if target.Type == TargetWebhook && target.Secret != "" {
			req.Header.Set("X-BOMHort-Signature", SignPayload(body, target.Secret))
		}

		resp, err := d.client.Do(req)
		if err != nil {
			// Avoid leaking the raw webhook URL inside net/url.Error.
			lastErr = fmt.Errorf("rule %q target %q: transport error on attempt %d", ruleName, target.Name, attempt+1)
			if attempt < d.maxRetries {
				if serr := d.sleep(ctx, backoff); serr != nil {
					return fmt.Errorf("rule %q target %q: %w", ruleName, target.Name, serr)
				}
				backoff = nextBackoff(backoff, d.maxBackoff)
			}
			continue
		}

		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrainBytes))
		_ = resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}

		lastErr = fmt.Errorf("rule %q target %q: HTTP %d", ruleName, target.Name, resp.StatusCode)
		if !isRetryableStatus(resp.StatusCode) || attempt == d.maxRetries {
			return lastErr
		}

		wait := backoff
		if ra := parseRetryAfter(resp.Header.Get("Retry-After"), d.maxBackoff); ra > 0 {
			wait = ra
		}
		if serr := d.sleep(ctx, wait); serr != nil {
			return fmt.Errorf("rule %q target %q: %w", ruleName, target.Name, serr)
		}
		backoff = nextBackoff(backoff, d.maxBackoff)
	}
	return lastErr
}

func isRetryableStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500
}

func nextBackoff(cur, max time.Duration) time.Duration {
	next := cur * 2
	if next > max {
		return max
	}
	return next
}

func parseRetryAfter(val string, max time.Duration) time.Duration {
	if val == "" {
		return 0
	}
	secs, err := strconv.Atoi(val)
	if err != nil || secs <= 0 {
		return 0
	}
	d := time.Duration(secs) * time.Second
	if d > max {
		return max
	}
	return d
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

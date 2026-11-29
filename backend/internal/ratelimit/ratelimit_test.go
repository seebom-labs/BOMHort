package ratelimit

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestTokenBucket_BurstImmediate(t *testing.T) {
	burst := 5
	tb := NewTokenBucket(1, burst)
	ctx := context.Background()

	start := time.Now()
	for i := 0; i < burst; i++ {
		if err := tb.Wait(ctx); err != nil {
			t.Fatalf("call %d: unexpected error: %v", i, err)
		}
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Errorf("burst of %d took %v, expected near-instant execution", burst, elapsed)
	}
}

func TestTokenBucket_RefillOverTime(t *testing.T) {
	// Rate: 20 tokens/sec = 1 token every 50ms. Burst: 1.
	tb := NewTokenBucket(20, 1)
	ctx := context.Background()

	// Consume initial token.
	if err := tb.Wait(ctx); err != nil {
		t.Fatalf("initial token: %v", err)
	}

	start := time.Now()
	if err := tb.Wait(ctx); err != nil {
		t.Fatalf("second token: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 30*time.Millisecond {
		t.Errorf("wait elapsed %v, want >= 30ms for refill", elapsed)
	}
}

func TestTokenBucket_MaxBurstCapped(t *testing.T) {
	burst := 3
	tb := NewTokenBucket(100, burst)
	ctx := context.Background()

	// Let bucket sit idle so tokens accumulate past max if uncapped.
	time.Sleep(50 * time.Millisecond)

	// We should only be able to consume exactly burst tokens without delay.
	for i := 0; i < burst; i++ {
		if err := tb.Wait(ctx); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}

	tb.mu.Lock()
	tokens := tb.tokens
	tb.mu.Unlock()
	if tokens > 1 {
		t.Errorf("tokens after exhausting burst = %f, want < 1", tokens)
	}
}

func TestTokenBucket_ContextCancelled(t *testing.T) {
	// Rate: 0.1 tokens/sec (1 token every 10s). Burst: 0.
	tb := NewTokenBucket(0.1, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := tb.Wait(ctx)
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait error = %v, want context cancellation error", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Errorf("Wait took %v to cancel, expected immediate cancellation", elapsed)
	}
}

func TestTokenBucket_Concurrent(t *testing.T) {
	tb := NewTokenBucket(200, 10)
	ctx := context.Background()

	const workers = 8
	const perWorker = 5
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				if err := tb.Wait(ctx); err != nil {
					t.Errorf("concurrent Wait: %v", err)
				}
			}
		}()
	}
	wg.Wait()
}

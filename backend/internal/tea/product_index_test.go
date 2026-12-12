package tea

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// scanCountingStore counts catalogue scans (QueryProducts) and can hold them
// open or fail them.
type scanCountingStore struct {
	*mockStore
	scans   atomic.Int32
	started chan struct{}
	release chan struct{}
	failure error
}

func (s *scanCountingStore) QueryProducts(ctx context.Context, page, pageSize uint64) ([]ProductSummary, uint64, error) {
	s.scans.Add(1)
	if s.started != nil {
		select {
		case s.started <- struct{}{}:
		default:
		}
	}
	if s.release != nil {
		select {
		case <-s.release:
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	if s.failure != nil {
		return nil, 0, s.failure
	}
	return s.mockStore.QueryProducts(ctx, page, pageSize)
}

type indexClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *indexClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *indexClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newIndexService(store Store) (*Service, *indexClock) {
	clock := &indexClock{now: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	svc := NewService(store)
	svc.now = clock.Now
	return svc, clock
}

const unknownProductUUID = "11111111-2222-4333-8444-555555555555"

func TestFindProductSharesOneCatalogueScan(t *testing.T) {
	store := &scanCountingStore{
		mockStore: &mockStore{products: []ProductSummary{{ProjectName: "alpha", RootPURL: "pkg:golang/example/alpha@1"}}},
		started:   make(chan struct{}, 1),
		release:   make(chan struct{}),
	}
	svc, _ := newIndexService(store)

	const callers = 12
	errs := make(chan error, callers)
	for range callers {
		go func() {
			_, err := svc.findProduct(context.Background(), unknownProductUUID)
			errs <- err
		}()
	}
	<-store.started
	close(store.release)
	for range callers {
		if err := <-errs; !errors.Is(err, ErrNotFound) {
			t.Fatalf("findProduct error = %v, want ErrNotFound", err)
		}
	}
	if got := store.scans.Load(); got != 1 {
		t.Fatalf("%d concurrent misses ran %d catalogue scans, want 1", callers, got)
	}
}

func TestFindProductTrustsTheIndexForTheTTL(t *testing.T) {
	store := &scanCountingStore{mockStore: &mockStore{products: []ProductSummary{{ProjectName: "alpha"}}}}
	svc, clock := newIndexService(store)
	ctx := context.Background()

	if _, err := svc.findProduct(ctx, ProductUUID("alpha")); err != nil {
		t.Fatalf("known UUID: %v", err)
	}
	for range 3 {
		if _, err := svc.findProduct(ctx, unknownProductUUID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown UUID error = %v, want ErrNotFound", err)
		}
	}
	if got := store.scans.Load(); got != 1 {
		t.Fatalf("scans inside the TTL = %d, want 1", got)
	}

	store.products = append(store.products, ProductSummary{ProjectName: "beta"})
	clock.Advance(projectIndexTTL)
	if _, err := svc.findProduct(ctx, ProductUUID("beta")); err != nil {
		t.Fatalf("a product added after the TTL: %v", err)
	}
	if got := store.scans.Load(); got != 2 {
		t.Fatalf("scans after the TTL = %d, want 2", got)
	}
}

func TestFindProductScansOnlyForUUIDs(t *testing.T) {
	store := &scanCountingStore{mockStore: &mockStore{products: []ProductSummary{{ProjectName: "alpha"}}}}
	svc, _ := newIndexService(store)

	for _, id := range []string{"no-such-project", "", "not a uuid"} {
		if _, err := svc.findProduct(context.Background(), id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("findProduct(%q) error = %v, want ErrNotFound", id, err)
		}
	}
	if got := store.scans.Load(); got != 0 {
		t.Fatalf("non-UUID misses ran %d catalogue scans, want 0", got)
	}
}

func TestFindProductScanSurvivesOneCallerGivingUp(t *testing.T) {
	store := &scanCountingStore{
		mockStore: &mockStore{products: []ProductSummary{{ProjectName: "alpha"}}},
		started:   make(chan struct{}, 1),
		release:   make(chan struct{}),
	}
	svc, _ := newIndexService(store)

	leaderCtx, cancel := context.WithCancel(context.Background())
	leader := make(chan error, 1)
	go func() {
		_, err := svc.findProduct(leaderCtx, ProductUUID("alpha"))
		leader <- err
	}()
	<-store.started

	follower := make(chan error, 1)
	go func() {
		_, err := svc.findProduct(context.Background(), ProductUUID("alpha"))
		follower <- err
	}()
	cancel()
	if err := <-leader; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller error = %v, want context.Canceled", err)
	}
	close(store.release)
	if err := <-follower; err != nil {
		t.Fatalf("another caller failed because the first gave up: %v", err)
	}
	if _, err := svc.findProduct(context.Background(), ProductUUID("alpha")); err != nil {
		t.Fatalf("a cancelled caller left the index unusable: %v", err)
	}
	if got := store.scans.Load(); got != 1 {
		t.Fatalf("scans = %d, want 1", got)
	}
}

func TestFindProductBacksOffAfterAFailedScan(t *testing.T) {
	boom := errors.New("clickhouse unavailable")
	store := &scanCountingStore{mockStore: &mockStore{products: []ProductSummary{{ProjectName: "alpha"}}}, failure: boom}
	svc, clock := newIndexService(store)
	ctx := context.Background()

	for range 3 {
		if _, err := svc.findProduct(ctx, unknownProductUUID); !errors.Is(err, boom) {
			t.Fatalf("findProduct error = %v, want the store error", err)
		}
	}
	if got := store.scans.Load(); got != 1 {
		t.Fatalf("scans during the backoff = %d, want 1", got)
	}

	store.failure = nil
	clock.Advance(projectIndexBackoff)
	if _, err := svc.findProduct(ctx, ProductUUID("alpha")); err != nil {
		t.Fatalf("after the backoff: %v", err)
	}
	if got := store.scans.Load(); got != 2 {
		t.Fatalf("scans after the backoff = %d, want 2", got)
	}
}

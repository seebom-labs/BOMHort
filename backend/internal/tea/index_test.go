package tea

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// countingStore counts full-catalogue scans so the index tests can assert how
// often a burst of misses reaches ClickHouse.
type countingStore struct {
	*mockStore
	mu    sync.Mutex
	calls int
}

func (c *countingStore) QueryProducts(ctx context.Context, page, pageSize uint64) ([]ProductSummary, uint64, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return c.mockStore.QueryProducts(ctx, page, pageSize)
}

func (c *countingStore) catalogueScans() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func catalogueStore() *countingStore {
	return &countingStore{mockStore: &mockStore{products: []ProductSummary{{
		ProjectName: "payments",
		Parent:      "Checkout",
		RootPURL:    "pkg:golang/example.com/payments@v1.0.0",
	}}}}
}

func TestFindProductRefreshesIndexAtMostOncePerTTL(t *testing.T) {
	store := catalogueStore()
	svc := NewService(store)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }
	unknown := uuid.NewString()

	for i := 0; i < 5; i++ {
		if _, err := svc.findProduct(context.Background(), unknown); !errors.Is(err, ErrNotFound) {
			t.Fatalf("miss %d = %v, want ErrNotFound", i, err)
		}
	}
	if got := store.catalogueScans(); got != 1 {
		t.Fatalf("5 misses inside the TTL performed %d catalogue scans, want 1", got)
	}

	now = now.Add(projectIndexTTL + time.Second)
	if _, err := svc.findProduct(context.Background(), unknown); !errors.Is(err, ErrNotFound) {
		t.Fatalf("miss after TTL = %v, want ErrNotFound", err)
	}
	if got := store.catalogueScans(); got != 2 {
		t.Fatalf("miss after TTL performed %d total catalogue scans, want 2", got)
	}
}

func TestConcurrentMissesShareOneIndexRefresh(t *testing.T) {
	store := catalogueStore()
	svc := NewService(store)
	unknown := uuid.NewString()

	const callers = 12
	start := make(chan struct{})
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.findProduct(context.Background(), unknown)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("concurrent miss = %v, want ErrNotFound", err)
		}
	}
	if got := store.catalogueScans(); got != 1 {
		t.Fatalf("%d concurrent misses performed %d catalogue scans, want 1", callers, got)
	}
}

func TestProjectNameMissDoesNotRefreshCatalogue(t *testing.T) {
	store := catalogueStore()
	svc := NewService(store)

	if _, err := svc.findProduct(context.Background(), "no-such-project"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("name miss = %v, want ErrNotFound", err)
	}
	if got := store.catalogueScans(); got != 0 {
		t.Fatalf("a name miss performed %d catalogue scans, want 0", got)
	}
}

func TestFindProductResolvesProductUUIDAfterRefresh(t *testing.T) {
	store := catalogueStore()
	svc := NewService(store)

	prod, err := svc.findProduct(context.Background(), ProductUUID("payments"))
	if err != nil {
		t.Fatalf("findProduct by product UUID: %v", err)
	}
	if prod.ProjectName != "payments" {
		t.Fatalf("project = %q, want payments", prod.ProjectName)
	}
	if got := store.catalogueScans(); got != 1 {
		t.Fatalf("product UUID lookup performed %d catalogue scans, want 1", got)
	}
}

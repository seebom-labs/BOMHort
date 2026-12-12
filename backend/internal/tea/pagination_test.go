package tea

import (
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	json "github.com/goccy/go-json"
)

// A page token is untrusted and the stores multiply it in uint64. The token
// below wrapped to offset 1 before the clamp, returning the first page again.
func TestParsePaginationClampsUnrepresentablePageToken(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/products?pageToken=10330176681277348906&pageSize=25", nil)
	page, pageSize := parsePagination(req)

	if pageSize != 25 {
		t.Fatalf("pageSize = %d, want 25", pageSize)
	}
	if page-1 > math.MaxUint64/pageSize {
		t.Fatalf("page %d still overflows the offset for pageSize %d", page, pageSize)
	}
	if want := math.MaxUint64/pageSize + 1; page != want {
		t.Fatalf("page = %d, want the first page past the representable end (%d)", page, want)
	}

	normal := httptest.NewRequest(http.MethodGet, "/products?pageToken=3&pageSize=25", nil)
	if page, _ := parsePagination(normal); page != 3 {
		t.Fatalf("normal token changed: page = %d, want 3", page)
	}
}

func TestHasNextPage(t *testing.T) {
	cases := []struct {
		page, size, total uint64
		want              bool
	}{
		{1, 25, 0, false},
		{1, 25, 25, false},
		{1, 25, 26, true},
		{2, 25, 50, false},
		{2, 25, 51, true},
		{4, 25, 100, false},
		{4, 25, 101, true},
		// Would be true if page*size wrapped.
		{math.MaxUint64, 25, 100, false},
		{10330176681277348906, 25, 100, false},
		{1, 0, 100, false},
	}
	for _, tc := range cases {
		if got := hasNextPage(tc.page, tc.size, tc.total); got != tc.want {
			t.Errorf("hasNextPage(%d, %d, %d) = %v, want %v", tc.page, tc.size, tc.total, got, tc.want)
		}
	}
}

func TestListProductsHugePageTokenReturnsEmptyPage(t *testing.T) {
	handler, _, _, _ := setupTestHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tea/products?pageToken=10330176681277348906&pageSize=25", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	var body PaginatedResponse[Product]
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Results) != 0 || body.HasNext {
		t.Fatalf("huge token returned %d results, hasNext=%v; want an empty page", len(body.Results), body.HasNext)
	}
}

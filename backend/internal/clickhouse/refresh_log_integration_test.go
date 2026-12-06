package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestLastRefreshReadsPlainMergeTree: cve_refresh_log is a plain MergeTree,
// so reading it with FINAL fails with ILLEGAL_FINAL, and the dashboard never
// showed the last refresh (#669). A completed run must be reported, a later
// run that is still running must not. Needs CLICKHOUSE_HOST, see testClient.
func TestLastRefreshReadsPlainMergeTree(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	// Later than anything else in the test database, so it is the max.
	done := time.Now().Add(24 * time.Hour).Truncate(time.Second).UTC()
	for _, l := range []RefreshLog{
		{RefreshID: uuid.New(), StartedAt: done.Add(-time.Minute), FinishedAt: done, NewVulnsFound: 7, Status: "completed"},
		{RefreshID: uuid.New(), StartedAt: done, FinishedAt: done.Add(time.Hour), Status: "running"},
	} {
		if err := c.InsertRefreshLog(ctx, l); err != nil {
			t.Fatal(err)
		}
	}

	got, err := c.QueryLastRefreshTime(ctx)
	if err != nil {
		t.Fatalf("QueryLastRefreshTime: %v", err)
	}
	if !got.Equal(done) {
		t.Fatalf("QueryLastRefreshTime = %v, want %v", got, done)
	}

	stats, err := c.QueryDashboardStats(ctx, VulnFilter{})
	if err != nil {
		t.Fatalf("QueryDashboardStats: %v", err)
	}
	if stats.LastCVERefresh != done.Format(time.RFC3339) || stats.NewVulnsSinceRefresh != 7 {
		t.Fatalf("dashboard last refresh = %q with %d new, want %q with 7",
			stats.LastCVERefresh, stats.NewVulnsSinceRefresh, done.Format(time.RFC3339))
	}
}

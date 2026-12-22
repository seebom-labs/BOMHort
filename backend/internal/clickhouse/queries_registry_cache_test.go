package clickhouse

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
)

// registryCacheConn records the rows of every batch that was sent.
type registryCacheConn struct {
	driver.Conn
	sent    []map[string]string
	sendErr error
}

func (c *registryCacheConn) PrepareBatch(context.Context, string, ...driver.PrepareBatchOption) (driver.Batch, error) {
	return &registryCacheBatch{conn: c, rows: map[string]string{}}, nil
}

type registryCacheBatch struct {
	driver.Batch
	conn *registryCacheConn
	rows map[string]string
}

func (b *registryCacheBatch) Append(v ...any) error {
	b.rows[v[0].(string)+"/"+v[1].(string)] = v[2].(string)
	return nil
}

func (b *registryCacheBatch) Send() error {
	if b.conn.sendErr != nil {
		return b.conn.sendErr
	}
	b.conn.sent = append(b.conn.sent, b.rows)
	return nil
}

func TestInsertRegistryLicenseCache_WritesOnlyChangedEntries(t *testing.T) {
	conn := &registryCacheConn{}
	c := &Client{Conn: conn}
	cache := map[string]string{"a@1": "MIT", "b@1": "!not-published", "transient@1": ""}

	insert := func(registry string) error {
		return c.InsertRegistryLicenseCache(context.Background(), registry, cache)
	}
	expect := func(step string, want ...map[string]string) {
		t.Helper()
		if len(conn.sent) != len(want) || (len(want) > 0 && !reflect.DeepEqual(conn.sent, want)) {
			t.Fatalf("%s: sent %v, want %v", step, conn.sent, want)
		}
		conn.sent = nil
	}

	if err := insert("npm"); err != nil {
		t.Fatal(err)
	}
	expect("first write", map[string]string{"npm/a@1": "MIT", "npm/b@1": "!not-published"})

	if err := insert("npm"); err != nil {
		t.Fatal(err)
	}
	expect("unchanged cache")

	// A failed write must stay pending.
	cache["c@1"] = "ISC"
	cache["b@1"] = "Apache-2.0"
	conn.sendErr = errors.New("write failed")
	if err := insert("npm"); !errors.Is(err, conn.sendErr) {
		t.Fatalf("err = %v, want the send error", err)
	}
	conn.sendErr = nil
	if err := insert("npm"); err != nil {
		t.Fatal(err)
	}
	expect("new and changed entries after a failed write",
		map[string]string{"npm/c@1": "ISC", "npm/b@1": "Apache-2.0"})

	// The same package key in another registry is a different row.
	if err := insert("pypi"); err != nil {
		t.Fatal(err)
	}
	expect("other registry", map[string]string{"pypi/a@1": "MIT", "pypi/b@1": "Apache-2.0", "pypi/c@1": "ISC"})
}

// TestRegistryLicenseCacheKeepsFetchedAt: re-saving the cache must not move
// fetched_at of unchanged rows (#857), neither within one worker nor after a
// restart that preloads the table. Needs CLICKHOUSE_HOST, see testClient.
func TestRegistryLicenseCacheKeepsFetchedAt(t *testing.T) {
	first := testClient(t)
	ctx := context.Background()
	registry := "test-" + uuid.NewString()

	fetchedAt := func(pkg string) time.Time {
		t.Helper()
		var at time.Time
		if err := first.Conn.QueryRow(ctx, `
			SELECT fetched_at FROM registry_license_cache FINAL
			WHERE registry = ? AND package = ?`, registry, pkg).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	save := func(c *Client, entries map[string]string) {
		t.Helper()
		if err := c.InsertRegistryLicenseCache(ctx, registry, entries); err != nil {
			t.Fatal(err)
		}
	}

	save(first, map[string]string{"a@1": "MIT"})
	original := fetchedAt("a@1")

	time.Sleep(1100 * time.Millisecond) // fetched_at has second precision
	save(first, map[string]string{"a@1": "MIT", "b@1": "!not-published"})
	if got := fetchedAt("a@1"); !got.Equal(original) {
		t.Errorf("fetched_at moved on re-save: %v -> %v", original, got)
	}
	if got := fetchedAt("b@1"); !got.After(original) {
		t.Errorf("new entry fetched_at = %v, want after %v", got, original)
	}

	restarted := testClient(t)
	cache, err := restarted.QueryRegistryLicenseCache(ctx, registry)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	save(restarted, cache)
	if got := fetchedAt("a@1"); !got.Equal(original) {
		t.Errorf("fetched_at moved after restart: %v -> %v", original, got)
	}
}

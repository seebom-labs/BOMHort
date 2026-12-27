package clickhouse

import (
	"context"
	"fmt"
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/depsdev"
)

// QueryLookalikeCache loads all cached package lookalike mappings from lookalike_cache.
func (c *Client) QueryLookalikeCache(ctx context.Context) (map[string][]string, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT system, package, lookalikes
		FROM lookalike_cache FINAL
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query lookalike cache: %w", err)
	}
	defer rows.Close()

	cache := make(map[string][]string)
	for rows.Next() {
		var system, pkg string
		var lookalikes []string
		if err := rows.Scan(&system, &pkg, &lookalikes); err != nil {
			return nil, fmt.Errorf("failed to scan lookalike cache row: %w", err)
		}
		if lookalikes == nil {
			lookalikes = []string{}
		}
		cache[system+":"+pkg] = lookalikes
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}
	return cache, nil
}

// InsertLookalikeCache batch-inserts resolved package lookalikes into the cache.
func (c *Client) InsertLookalikeCache(ctx context.Context, entries map[string][]string) error {
	if len(entries) == 0 {
		return nil
	}

	batch, err := c.Conn.PrepareBatch(ctx,
		`INSERT INTO lookalike_cache (system, package, lookalikes)`)
	if err != nil {
		return fmt.Errorf("failed to prepare lookalike cache batch: %w", err)
	}

	for key, lookalikes := range entries {
		colon := strings.IndexByte(key, ':')
		if colon <= 0 || colon == len(key)-1 {
			continue
		}
		system := key[:colon]
		pkg := key[colon+1:]
		if lookalikes == nil {
			lookalikes = []string{}
		}
		if err := batch.Append(system, pkg, lookalikes); err != nil {
			return fmt.Errorf("failed to append lookalike cache entry %s: %w", key, err)
		}
	}

	return batch.Send()
}

// queryLookalikesForPURLs loads non-empty cached lookalikes keyed by
// "lower(system):package" for all supported PURLs in one batch query.
func (c *Client) queryLookalikesForPURLs(ctx context.Context, purls []string) map[string][]string {
	var pkgNames []string
	seen := make(map[string]bool)
	for _, rawPURL := range purls {
		if rawPURL == "" {
			continue
		}
		if pv, ok := depsdev.ExtractPackage(rawPURL); ok && !seen[pv.Name] {
			seen[pv.Name] = true
			pkgNames = append(pkgNames, pv.Name)
		}
	}
	out := make(map[string][]string)
	if len(pkgNames) == 0 {
		return out
	}

	rows, err := c.Conn.Query(ctx, `
		SELECT lower(system), package, lookalikes
		FROM lookalike_cache FINAL
		WHERE package IN (?)
	`, pkgNames)
	if err != nil {
		return out
	}
	defer rows.Close()

	for rows.Next() {
		var sys, pkg string
		var lks []string
		if err := rows.Scan(&sys, &pkg, &lks); err == nil && len(lks) > 0 {
			out[sys+":"+pkg] = lks
		}
	}
	return out
}

func resolveNodeLookalikes(storedCSV, purl string, cache map[string][]string) []string {
	if storedCSV != "" {
		var out []string
		for _, part := range strings.Split(storedCSV, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if purl != "" && len(cache) > 0 {
		if pv, ok := depsdev.ExtractPackage(purl); ok {
			if lks := cache[strings.ToLower(pv.System)+":"+pv.Name]; len(lks) > 0 {
				return lks
			}
		}
	}
	return nil
}

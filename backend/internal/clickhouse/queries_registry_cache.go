package clickhouse

import (
	"context"
	"fmt"
	"maps"
)

// QueryRegistryLicenseCache loads all cached package→license mappings for a
// registry (e.g. "npm") from registry_license_cache.
func (c *Client) QueryRegistryLicenseCache(ctx context.Context, registry string) (map[string]string, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT package, spdx_id
		FROM registry_license_cache FINAL
		WHERE registry = ?
	`, registry)
	if err != nil {
		return nil, fmt.Errorf("failed to query %s license cache: %w", registry, err)
	}
	defer rows.Close()

	cache := make(map[string]string)
	for rows.Next() {
		var pkg, spdxID string
		if err := rows.Scan(&pkg, &spdxID); err != nil {
			return nil, fmt.Errorf("failed to scan %s license cache row: %w", registry, err)
		}
		// "" rows are transient failures cached before #481; skip so they retry.
		if spdxID == "" {
			continue
		}
		cache[pkg] = spdxID
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}
	c.markRegistryStored(registry, cache)
	return cache, nil
}

// InsertRegistryLicenseCache batch-inserts resolved registry licenses into the
// cache. Callers pass their whole in-memory cache; entries this client already
// read or wrote with the same value are skipped, because re-inserting a row
// resets its fetched_at (#857).
func (c *Client) InsertRegistryLicenseCache(ctx context.Context, registry string, entries map[string]string) error {
	changed := c.changedRegistryEntries(registry, entries)
	if len(changed) == 0 {
		return nil
	}

	batch, err := c.Conn.PrepareBatch(ctx,
		`INSERT INTO registry_license_cache (registry, package, spdx_id)`)
	if err != nil {
		return fmt.Errorf("failed to prepare %s license cache batch: %w", registry, err)
	}

	for pkg, spdxID := range changed {
		if err := batch.Append(registry, pkg, spdxID); err != nil {
			return fmt.Errorf("failed to append cache entry %s: %w", pkg, err)
		}
	}

	if err := batch.Send(); err != nil {
		return fmt.Errorf("failed to send %s license cache batch: %w", registry, err)
	}
	// Only after a successful send, so a failed write is retried next time.
	c.markRegistryStored(registry, changed)
	return nil
}

// changedRegistryEntries returns the non-empty entries that are not known to be
// stored with the same value.
func (c *Client) changedRegistryEntries(registry string, entries map[string]string) map[string]string {
	c.registryStoredMu.Lock()
	defer c.registryStoredMu.Unlock()

	stored := c.registryStored[registry]
	changed := make(map[string]string)
	for pkg, spdxID := range entries {
		if spdxID != "" && stored[pkg] != spdxID {
			changed[pkg] = spdxID
		}
	}
	return changed
}

// markRegistryStored records entries as present in registry_license_cache.
func (c *Client) markRegistryStored(registry string, entries map[string]string) {
	c.registryStoredMu.Lock()
	defer c.registryStoredMu.Unlock()

	if c.registryStored == nil {
		c.registryStored = make(map[string]map[string]string)
	}
	if c.registryStored[registry] == nil {
		c.registryStored[registry] = make(map[string]string, len(entries))
	}
	maps.Copy(c.registryStored[registry], entries)
}

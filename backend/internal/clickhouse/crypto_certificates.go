package clickhouse

import (
	"context"
	"fmt"
	"time"
)

// QueryCryptoCertificates lists declared certificates with parseable expiry
// at or before cutoff, including certificates that have already expired.
func (c *Client) QueryCryptoCertificates(ctx context.Context, project string, historical bool, cutoff time.Time, page, pageSize uint64) (*CryptoInventory, error) {
	return c.QueryCryptoCertificatesFiltered(ctx, CryptoInventoryFilters{Project: project, Historical: historical}, cutoff, page, pageSize)
}

func (c *Client) QueryCryptoCertificatesFiltered(ctx context.Context, filters CryptoInventoryFilters, cutoff time.Time, page, pageSize uint64) (*CryptoInventory, error) {
	from, args, err := cryptoInventoryFrom(filters)
	if err != nil {
		return nil, err
	}
	expiry := `JSONExtractString(a.asset_json, 'properties', 'certificateProperties', 'notValidAfter')`
	parsed := `parseDateTime64BestEffortOrNull(` + expiry + `, 9, 'UTC')`
	from += ` AND a.asset_type = 'certificate'
		AND match(` + expiry + `, '^(19[0-9][0-9]|20[0-9][0-9]|21[0-9][0-9]|22[0-5][0-9]|226[01])-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]+|)(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$')
		AND ` + parsed + ` <= parseDateTime64BestEffort(?, 9, 'UTC')`
	args = append(args, cutoff.UTC().Format(time.RFC3339Nano))
	result := &CryptoInventory{Data: []CryptoInventoryItem{}, Page: page, PageSize: pageSize}
	if err := c.Conn.QueryRow(ctx, `SELECT count()`+from, args...).Scan(&result.Total); err != nil {
		return nil, fmt.Errorf("count expiring certificates: %w", err)
	}
	if page == 0 || pageSize == 0 || page-1 > ^uint64(0)/pageSize {
		return result, nil
	}
	rows, err := c.Conn.Query(ctx, cryptoInventorySelect+from+` ORDER BY `+parsed+`, d.sbom_id, a.asset_index LIMIT ? OFFSET ?`,
		append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return nil, fmt.Errorf("query expiring certificates: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scanCryptoInventory(rows)
		if err != nil {
			return nil, err
		}
		result.Data = append(result.Data, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read expiring certificates: %w", err)
	}
	return result, nil
}

package clickhouse

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/kev"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// CISA Known Exploited Vulnerabilities (kev_catalog, migration 039).
//
// Each source is a snapshot: a successful sync writes all of its rows with
// the same fetched_at, and only rows from each source's newest snapshot are
// current. Entries removed upstream disappear on the next sync, and a failed
// sync leaves the previous snapshot intact.
const currentKEVCatalog = `(
	SELECT source, cve_id, date_added, due_date, known_ransomware_use, required_action
	FROM kev_catalog FINAL
	WHERE (source, fetched_at) IN (SELECT source, max(fetched_at) FROM kev_catalog GROUP BY source)
)`

// kevIDs is the set of CVE ids in the current KEV snapshot, probed as a hash
// set by ClickHouse.
const kevIDs = `(SELECT cve_id FROM ` + currentKEVCatalog + `)`

// kevPredicate matches findings whose vuln_id or any alias is listed in KEV.
const kevPredicate = `(vuln_id IN ` + kevIDs + ` OR arrayExists(a -> a IN ` + kevIDs + `, aliases))`

// kevPredicateFor qualifies kevPredicate with a table alias (e.g. "v" or "f").
func kevPredicateFor(alias string) string {
	return `(` + alias + `.vuln_id IN ` + kevIDs + ` OR arrayExists(a -> a IN ` + kevIDs + `, ` + alias + `.aliases))`
}

// LatestKEVMeta returns the catalog_version and date_released of the newest
// snapshot stored for source, or zero values when the table has no rows for it.
func (c *Client) LatestKEVMeta(ctx context.Context, source string) (kev.SnapshotMeta, error) {
	var meta kev.SnapshotMeta
	err := c.Conn.QueryRow(ctx, `
		SELECT catalog_version, date_released
		FROM kev_catalog FINAL
		WHERE source = ?
		ORDER BY fetched_at DESC
		LIMIT 1
	`, source).Scan(&meta.CatalogVersion, &meta.DateReleased)
	if err != nil {
		if isNoRows(err) {
			return kev.SnapshotMeta{}, nil
		}
		return kev.SnapshotMeta{}, fmt.Errorf("failed to query latest KEV metadata for %s: %w", source, err)
	}
	return meta, nil
}

// InsertKEVEntries writes a full KEV snapshot for a source in one batch.
func (c *Client) InsertKEVEntries(ctx context.Context, rows []kev.Row) error {
	if len(rows) == 0 {
		return nil
	}
	batch, err := c.Conn.PrepareBatch(ctx,
		`INSERT INTO kev_catalog (source, cve_id, date_added, due_date, known_ransomware_use, required_action, catalog_version, date_released, fetched_at)`)
	if err != nil {
		return fmt.Errorf("failed to prepare kev_catalog batch: %w", err)
	}
	for _, r := range rows {
		if err := batch.Append(
			r.Source,
			r.CVEID,
			r.DateAdded,
			r.DueDate,
			r.KnownRansomwareUse,
			r.RequiredAction,
			r.CatalogVersion,
			r.DateReleased,
			r.FetchedAt,
		); err != nil {
			return fmt.Errorf("failed to append KEV entry %s/%s: %w", r.Source, r.CVEID, err)
		}
	}
	return batch.Send()
}

// kevEntry is one current KEV catalogue row returned by QueryKEVEntries.
type kevEntry struct {
	Source             string
	CVEID              string
	DateAdded          time.Time
	DueDate            time.Time
	KnownRansomwareUse bool
	RequiredAction     string
}

// QueryKEVEntries returns current KEV entries matching ids, keyed by CVE id.
func (c *Client) QueryKEVEntries(ctx context.Context, ids []string) (map[string][]kevEntry, error) {
	out := make(map[string][]kevEntry)
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := c.Conn.Query(ctx, `
		SELECT source, cve_id, date_added, due_date, known_ransomware_use, required_action
		FROM `+currentKEVCatalog+`
		WHERE cve_id IN (?)
	`, ids)
	if err != nil {
		return nil, fmt.Errorf("failed to query KEV entries: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var e kevEntry
		if err := rows.Scan(&e.Source, &e.CVEID, &e.DateAdded, &e.DueDate, &e.KnownRansomwareUse, &e.RequiredAction); err != nil {
			return nil, fmt.Errorf("failed to scan KEV entry: %w", err)
		}
		out[e.CVEID] = append(out[e.CVEID], e)
	}
	return out, rows.Err()
}

func kevLookupIDs(items []dto.VulnerabilityListItem) []string {
	seen := map[string]struct{}{}
	var ids []string
	add := func(id string) {
		cve, ok := kev.NormalizeCVE(id)
		if !ok {
			return
		}
		if _, dup := seen[cve]; dup {
			return
		}
		seen[cve] = struct{}{}
		ids = append(ids, cve)
	}
	for _, it := range items {
		add(it.VulnID)
		for _, a := range it.Aliases {
			add(a)
		}
	}
	return ids
}

func formatKEVDate(t time.Time) string {
	if t.IsZero() || t.UTC().Year() <= 1970 {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}

// attachKEV populates the KEV fields on each item from entries (keyed by CVE
// id), matching the finding's vuln_id and all of its aliases. When multiple
// entries match, the earliest date_added and earliest due_date win, ransomware
// is ORed, and distinct sources are sorted alphabetically.
func attachKEV(items []dto.VulnerabilityListItem, entries map[string][]kevEntry) {
	for i := range items {
		it := &items[i]
		it.KEVListed = false
		it.KEVDateAdded = ""
		it.KEVDueDate = ""
		it.KEVRansomware = false
		it.KEVRequiredAction = ""
		it.KEVSources = nil

		var matched []kevEntry
		seenKey := map[string]struct{}{}
		for _, id := range append([]string{it.VulnID}, it.Aliases...) {
			cve, ok := kev.NormalizeCVE(id)
			if !ok {
				continue
			}
			for _, e := range entries[cve] {
				k := e.Source + "\x00" + e.CVEID
				if _, dup := seenKey[k]; dup {
					continue
				}
				seenKey[k] = struct{}{}
				matched = append(matched, e)
			}
		}
		if len(matched) == 0 {
			continue
		}

		it.KEVListed = true
		sourceSet := map[string]struct{}{}
		var earliestAdded, earliestDue time.Time
		for _, e := range matched {
			if e.Source != "" {
				sourceSet[e.Source] = struct{}{}
			}
			if e.KnownRansomwareUse {
				it.KEVRansomware = true
			}
			if !e.DateAdded.IsZero() && e.DateAdded.UTC().Year() > 1970 &&
				(earliestAdded.IsZero() || e.DateAdded.Before(earliestAdded)) {
				earliestAdded = e.DateAdded
			}
			if !e.DueDate.IsZero() && e.DueDate.UTC().Year() > 1970 &&
				(earliestDue.IsZero() || e.DueDate.Before(earliestDue)) {
				earliestDue = e.DueDate
			}
			if it.KEVRequiredAction == "" && e.RequiredAction != "" {
				it.KEVRequiredAction = e.RequiredAction
			}
		}
		it.KEVDateAdded = formatKEVDate(earliestAdded)
		it.KEVDueDate = formatKEVDate(earliestDue)

		if len(sourceSet) > 0 {
			sources := make([]string, 0, len(sourceSet))
			for s := range sourceSet {
				sources = append(sources, s)
			}
			sort.Strings(sources)
			it.KEVSources = sources
		}
	}
}

// enrichKEV looks up and attaches KEV catalogue status for items.
func (c *Client) enrichKEV(ctx context.Context, items []dto.VulnerabilityListItem) error {
	if len(items) == 0 {
		return nil
	}
	entries, err := c.QueryKEVEntries(ctx, kevLookupIDs(items))
	if err != nil {
		return err
	}
	attachKEV(items, entries)
	return nil
}

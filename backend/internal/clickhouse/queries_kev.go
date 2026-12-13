package clickhouse

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/kev"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// CISA Known Exploited Vulnerabilities (kev_catalog, migration 043).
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

// LatestKEVMeta returns the catalog_version, date_released, entry count, and
// timestamp of the newest snapshot stored for source, or zero values when the
// table has no rows for it.
func (c *Client) LatestKEVMeta(ctx context.Context, source string) (kev.SnapshotMeta, error) {
	var meta kev.SnapshotMeta
	var fetchedAt time.Time
	err := c.Conn.QueryRow(ctx, `
		SELECT catalog_version, date_released, count(), max(fetched_at)
		FROM kev_catalog FINAL
		WHERE source = ?
			AND fetched_at = (SELECT max(fetched_at) FROM kev_catalog WHERE source = ?)
		GROUP BY catalog_version, date_released
	`, source, source).Scan(&meta.CatalogVersion, &meta.DateReleased, &meta.EntryCount, &fetchedAt)
	if err != nil {
		if isNoRows(err) {
			return kev.SnapshotMeta{}, nil
		}
		return kev.SnapshotMeta{}, fmt.Errorf("failed to query latest KEV metadata for %s: %w", source, err)
	}
	if !fetchedAt.IsZero() && fetchedAt.UTC().Year() > 1970 {
		meta.LastSuccessAt = fetchedAt.UTC()
	}
	return meta, nil
}

// RecordKEVSyncStatus inserts the outcome of one KEV sync attempt into
// kev_sync_status.
func (c *Client) RecordKEVSyncStatus(ctx context.Context, s kev.SyncStatus) error {
	lastAttempt := s.LastAttemptAt
	if lastAttempt.IsZero() {
		lastAttempt = time.Now().UTC().Truncate(time.Second)
	}
	lastSuccess := s.LastSuccessAt
	if lastSuccess.IsZero() {
		lastSuccess = time.Unix(0, 0).UTC()
	}
	return c.Conn.Exec(ctx, `
		INSERT INTO kev_sync_status
			(source, status, catalog_version, date_released, entry_count, last_attempt_at, last_success_at, last_error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, s.Source, s.Status, s.CatalogVersion, s.DateReleased, s.EntryCount, lastAttempt.UTC(), lastSuccess.UTC(), s.LastError)
}

func formatKEVTimestamp(t time.Time) string {
	if t.IsZero() || t.UTC().Year() <= 1970 {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// QueryKEVStatus returns the per-source KEV catalogue state (loaded version,
// entry count, and latest sync attempt/success/error) for GET /api/v1/kev/status.
func (c *Client) QueryKEVStatus(ctx context.Context, enabled bool) (*dto.KEVStatusResponse, error) {
	statusBySource := make(map[string]kev.SyncStatus)
	rows, err := c.Conn.Query(ctx, `
		SELECT source, status, catalog_version, date_released, entry_count, last_attempt_at, last_success_at, last_error
		FROM kev_sync_status FINAL
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query kev_sync_status: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var s kev.SyncStatus
		if err := rows.Scan(
			&s.Source, &s.Status, &s.CatalogVersion, &s.DateReleased,
			&s.EntryCount, &s.LastAttemptAt, &s.LastSuccessAt, &s.LastError,
		); err != nil {
			return nil, fmt.Errorf("failed to scan kev_sync_status row: %w", err)
		}
		if prev, ok := statusBySource[s.Source]; !ok || s.LastAttemptAt.After(prev.LastAttemptAt) {
			statusBySource[s.Source] = s
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kev_sync_status rows error: %w", err)
	}

	// Ensure CISA is always represented, plus any other recorded sources.
	sources := []string{kev.SourceCISA}
	seen := map[string]struct{}{kev.SourceCISA: {}}
	for src := range statusBySource {
		if _, ok := seen[src]; !ok {
			seen[src] = struct{}{}
			sources = append(sources, src)
		}
	}
	sort.Strings(sources[1:])

	snapBySource := make(map[string]kev.SnapshotMeta, len(sources))
	for _, src := range sources {
		snap, err := c.LatestKEVMeta(ctx, src)
		if err != nil {
			return nil, err
		}
		snapBySource[src] = snap
	}
	return buildKEVStatusResponse(enabled, sources, statusBySource, snapBySource), nil
}

func buildKEVStatusResponse(
	enabled bool,
	sources []string,
	statusBySource map[string]kev.SyncStatus,
	snapBySource map[string]kev.SnapshotMeta,
) *dto.KEVStatusResponse {
	out := make([]dto.KEVSourceStatus, 0, len(sources))
	for _, src := range sources {
		st := statusBySource[src]
		snap := snapBySource[src]
		entryCount := snap.EntryCount
		if entryCount == 0 {
			entryCount = st.EntryCount
		}
		catVer := snap.CatalogVersion
		if catVer == "" {
			catVer = st.CatalogVersion
		}
		dateRel := snap.DateReleased
		if dateRel == "" {
			dateRel = st.DateReleased
		}
		lastSuccess := st.LastSuccessAt
		if lastSuccess.IsZero() || lastSuccess.UTC().Year() <= 1970 {
			lastSuccess = snap.LastSuccessAt
		}

		sourceDisabled := !enabled || st.Status == kev.SyncResultSkipped
		state := "ok"
		switch {
		case sourceDisabled:
			state = "disabled"
		case st.Status == kev.SyncResultFailed:
			state = "sync_failed"
		case entryCount == 0:
			state = "missing"
		}

		out = append(out, dto.KEVSourceStatus{
			Source:         src,
			State:          state,
			CatalogVersion: catVer,
			DateReleased:   dateRel,
			EntryCount:     entryCount,
			LastAttemptAt:  formatKEVTimestamp(st.LastAttemptAt),
			LastSuccessAt:  formatKEVTimestamp(lastSuccess),
			LastResult:     st.Status,
			LastError:      st.LastError,
		})
	}

	overall := "ok"
	effectiveEnabled := enabled
	if len(out) > 0 {
		overall = out[0].State
		allDisabled := true
		for _, s := range out {
			if s.State != "disabled" {
				allDisabled = false
			}
			switch {
			case s.State == "sync_failed":
				overall = "sync_failed"
			case s.State == "missing" && overall != "sync_failed":
				overall = "missing"
			case s.State == "disabled" && overall == "ok":
				overall = "disabled"
			}
		}
		if allDisabled {
			effectiveEnabled = false
		}
	}

	return &dto.KEVStatusResponse{
		Enabled: effectiveEnabled,
		State:   overall,
		Sources: out,
	}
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
		dateAdded := r.DateAdded
		if dateAdded.IsZero() {
			dateAdded = time.Unix(0, 0).UTC()
		}
		dueDate := r.DueDate
		if dueDate.IsZero() {
			dueDate = time.Unix(0, 0).UTC()
		}
		if err := batch.Append(
			r.Source,
			r.CVEID,
			dateAdded,
			dueDate,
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

// QueryAllKEVEntries loads the entire current KEV snapshot (~1,800 rows) once
// into memory so streaming exports can attach KEV fields without issuing a
// ClickHouse lookup per batch.
func (c *Client) QueryAllKEVEntries(ctx context.Context) (map[string][]kevEntry, error) {
	out := make(map[string][]kevEntry)
	rows, err := c.Conn.Query(ctx, `
		SELECT source, cve_id, date_added, due_date, known_ransomware_use, required_action
		FROM `+currentKEVCatalog+`
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query all KEV entries: %w", err)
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

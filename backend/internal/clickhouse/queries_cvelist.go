package clickhouse

import (
	"context"
	"fmt"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/cvelist"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

const ssvcPredicate = `(vuln_id IN (SELECT cve_id FROM cve_records FINAL WHERE ssvc_exploitation = ?) OR arrayExists(a -> a IN (SELECT cve_id FROM cve_records FINAL WHERE ssvc_exploitation = ?), aliases))`
const ssvcUnreportedPredicate = `(vuln_id NOT IN (SELECT cve_id FROM cve_records FINAL WHERE ssvc_exploitation IN ('active', 'poc', 'none')) AND NOT arrayExists(a -> a IN (SELECT cve_id FROM cve_records FINAL WHERE ssvc_exploitation IN ('active', 'poc', 'none')), aliases))`

// LatestCVEModified returns the newest modified timestamp in cve_records, or
// zero time when the table is empty.
func (c *Client) LatestCVEModified(ctx context.Context) (time.Time, error) {
	var latest time.Time
	if err := c.Conn.QueryRow(ctx, `SELECT max(modified) FROM cve_records`).Scan(&latest); err != nil {
		return time.Time{}, fmt.Errorf("failed to query latest cve modified: %w", err)
	}
	if latest.Unix() <= 0 {
		return time.Time{}, nil
	}
	return latest, nil
}

// InsertCVERecords writes a batch of projected cvelistV5 records.
func (c *Client) InsertCVERecords(ctx context.Context, records []cvelist.Record) error {
	if len(records) == 0 {
		return nil
	}
	batch, err := c.Conn.PrepareBatch(ctx, `
		INSERT INTO cve_records (
			cve_id, cna_cvss, cna_cvss_vector, cna_cvss_version,
			adp_cvss, adp_cvss_vector, adp_cvss_version,
			ssvc_exploitation, ssvc_automatable, ssvc_technical_impact, ssvc_timestamp,
			cwe_ids, affected_purls, modified
		)`)
	if err != nil {
		return fmt.Errorf("failed to prepare cve_records batch: %w", err)
	}
	for _, r := range records {
		cwes := r.CWEIDs
		if cwes == nil {
			cwes = []string{}
		}
		purls := r.AffectedPURLs
		if purls == nil {
			purls = []string{}
		}
		ts := r.SSVCTimestamp
		if ts.IsZero() {
			ts = time.Unix(0, 0).UTC()
		}
		if err := batch.Append(
			r.CVEID, r.CNACVSS, r.CNACVSSVector, r.CNACVSSVersion,
			r.ADPCVSS, r.ADPCVSSVector, r.ADPCVSSVersion,
			r.SSVCExploitation, r.SSVCAutomatable, r.SSVCTechnicalImpact, ts,
			cwes, purls, r.Modified,
		); err != nil {
			return fmt.Errorf("failed to append cve record %s: %w", r.CVEID, err)
		}
	}
	return batch.Send()
}

// QueryCVERecords returns cve_records keyed by cve_id for the given CVE ids.
func (c *Client) QueryCVERecords(ctx context.Context, ids []string) (map[string]cvelist.Record, error) {
	out := make(map[string]cvelist.Record)
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := c.Conn.Query(ctx, `
		SELECT
			cve_id, cna_cvss, cna_cvss_vector, cna_cvss_version,
			adp_cvss, adp_cvss_vector, adp_cvss_version,
			ssvc_exploitation, ssvc_automatable, ssvc_technical_impact, ssvc_timestamp,
			cwe_ids, affected_purls, modified
		FROM cve_records FINAL
		WHERE cve_id IN (?)
	`, ids)
	if err != nil {
		return nil, fmt.Errorf("failed to query cve records: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r cvelist.Record
		if err := rows.Scan(
			&r.CVEID, &r.CNACVSS, &r.CNACVSSVector, &r.CNACVSSVersion,
			&r.ADPCVSS, &r.ADPCVSSVector, &r.ADPCVSSVersion,
			&r.SSVCExploitation, &r.SSVCAutomatable, &r.SSVCTechnicalImpact, &r.SSVCTimestamp,
			&r.CWEIDs, &r.AffectedPURLs, &r.Modified,
		); err != nil {
			return nil, fmt.Errorf("failed to scan cve record: %w", err)
		}
		out[r.CVEID] = r
	}
	return out, rows.Err()
}

func attachCVERecords(items []dto.VulnerabilityListItem, recs map[string]cvelist.Record) {
	for i := range items {
		it := &items[i]
		rec, ok := matchCVERecord(it, recs)
		if !ok {
			continue
		}
		if rec.SSVCExploitation != "" || rec.SSVCAutomatable != "" || rec.SSVCTechnicalImpact != "" {
			it.SSVCExploitation = rec.SSVCExploitation
			it.SSVCAutomatable = rec.SSVCAutomatable
			it.SSVCTechnicalImpact = rec.SSVCTechnicalImpact
			if !rec.SSVCTimestamp.IsZero() && rec.SSVCTimestamp.Unix() > 0 {
				it.SSVCTimestamp = rec.SSVCTimestamp.UTC().Format(time.RFC3339)
			}
		}
		if len(it.CWEIDs) == 0 && len(rec.CWEIDs) > 0 {
			it.CWEIDs = rec.CWEIDs
		}
		if it.CVSSScore == 0 {
			if rec.CNACVSS > 0 {
				it.CVSSScore = rec.CNACVSS
				it.CVSSVector = rec.CNACVSSVector
				it.CVSSVersion = rec.CNACVSSVersion
				it.CVSSSource = "cna"
			} else if rec.ADPCVSS > 0 {
				it.CVSSScore = rec.ADPCVSS
				it.CVSSVector = rec.ADPCVSSVector
				it.CVSSVersion = rec.ADPCVSSVersion
				it.CVSSSource = "adp"
			}
		}
	}
}

func matchCVERecord(it *dto.VulnerabilityListItem, recs map[string]cvelist.Record) (cvelist.Record, bool) {
	if r, ok := recs[it.VulnID]; ok {
		return r, true
	}
	for _, alias := range it.Aliases {
		if r, ok := recs[alias]; ok {
			return r, true
		}
	}
	return cvelist.Record{}, false
}

// enrichCVERecords looks up and attaches cvelistV5 SSVC, CWE, and CVSS fallback
// metadata for items.
func (c *Client) enrichCVERecords(ctx context.Context, items []dto.VulnerabilityListItem) error {
	if len(items) == 0 {
		return nil
	}
	ids := exploitLookupIDs(items)
	if len(ids) == 0 {
		return nil
	}
	recs, err := c.QueryCVERecords(ctx, ids)
	if err != nil {
		return err
	}
	attachCVERecords(items, recs)
	return nil
}

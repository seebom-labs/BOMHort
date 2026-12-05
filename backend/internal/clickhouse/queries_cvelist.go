package clickhouse

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/cvelist"
	"github.com/seebom-labs/bomhort/backend/internal/exploit"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/internal/osvutil"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

const ssvcIDsForExploitation = `(SELECT cve_id FROM cve_records FINAL WHERE ssvc_exploitation = ?)`

// ssvcExploitationPredicate filters findings whose vuln_id or any alias matches
// a cve_records row with the requested SSVC exploitation status. Like
// exploitPredicate, it is row-local and never rescans vulnerabilities.
const ssvcExploitationPredicate = `(vuln_id IN ` + ssvcIDsForExploitation + ` OR arrayExists(a -> a IN ` + ssvcIDsForExploitation + `, aliases))`

// CVERecordStats returns the number of stored cve_records rows and their newest
// upstream modified timestamp. Returns a zero MaxModified when empty.
func (c *Client) CVERecordStats(ctx context.Context) (cvelist.Stats, error) {
	var stats cvelist.Stats
	if err := c.Conn.QueryRow(ctx, `SELECT count(), max(modified) FROM cve_records FINAL`).Scan(&stats.Count, &stats.MaxModified); err != nil {
		return cvelist.Stats{}, fmt.Errorf("failed to query cve_records stats: %w", err)
	}
	if stats.Count == 0 || stats.MaxModified.Unix() <= 0 {
		stats.MaxModified = time.Time{}
	}
	return stats, nil
}

// InsertCVERecords inserts a batch of cvelistV5 records into cve_records.
func (c *Client) InsertCVERecords(ctx context.Context, records []cvelist.Record) error {
	if len(records) == 0 {
		return nil
	}
	batch, err := c.Conn.PrepareBatch(ctx, `INSERT INTO cve_records (
		cve_id, state,
		cna_cvss_score, cna_cvss_vector, cna_cvss_version,
		adp_cvss_score, adp_cvss_vector, adp_cvss_version,
		ssvc_exploitation, ssvc_automatable, ssvc_technical_impact, ssvc_timestamp,
		cwe_ids, affected_purls, modified
	)`)
	if err != nil {
		return fmt.Errorf("failed to prepare cve_records batch: %w", err)
	}
	now := time.Now().UTC()
	for _, r := range records {
		cwes := r.CWEIDs
		if cwes == nil {
			cwes = []string{}
		}
		purls := r.AffectedPURLs
		if purls == nil {
			purls = []string{}
		}
		ssvcTS := r.SSVCTimestamp
		if ssvcTS.IsZero() {
			ssvcTS = time.Unix(0, 0).UTC()
		}
		mod := r.Modified
		if mod.IsZero() {
			mod = now
		}
		if err := batch.Append(
			r.CVEID, r.State,
			r.CNACVSSScore, r.CNACVSSVector, r.CNACVSSVersion,
			r.ADPCVSSScore, r.ADPCVSSVector, r.ADPCVSSVersion,
			r.SSVCExploitation, r.SSVCAutomatable, r.SSVCTechnicalImpact, ssvcTS.UTC(),
			cwes, purls, mod.UTC(),
		); err != nil {
			return fmt.Errorf("failed to append cve_record %s: %w", r.CVEID, err)
		}
	}
	return batch.Send()
}

// QueryCVERecords loads projected cve_records entries for the requested CVE IDs.
func (c *Client) QueryCVERecords(ctx context.Context, ids []string) (map[string]cvelist.Record, error) {
	out := make(map[string]cvelist.Record)
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := c.Conn.Query(ctx, `
		SELECT
			cve_id, state,
			cna_cvss_score, cna_cvss_vector, cna_cvss_version,
			adp_cvss_score, adp_cvss_vector, adp_cvss_version,
			ssvc_exploitation, ssvc_automatable, ssvc_technical_impact, ssvc_timestamp,
			cwe_ids, affected_purls, modified
		FROM cve_records FINAL
		WHERE cve_id IN (?)
	`, ids)
	if err != nil {
		return nil, fmt.Errorf("failed to query cve_records: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r cvelist.Record
		if err := rows.Scan(
			&r.CVEID, &r.State,
			&r.CNACVSSScore, &r.CNACVSSVector, &r.CNACVSSVersion,
			&r.ADPCVSSScore, &r.ADPCVSSVector, &r.ADPCVSSVersion,
			&r.SSVCExploitation, &r.SSVCAutomatable, &r.SSVCTechnicalImpact, &r.SSVCTimestamp,
			&r.CWEIDs, &r.AffectedPURLs, &r.Modified,
		); err != nil {
			return nil, fmt.Errorf("failed to scan cve_record: %w", err)
		}
		if r.SSVCTimestamp.Unix() <= 0 {
			r.SSVCTimestamp = time.Time{}
		}
		out[r.CVEID] = r
	}
	return out, rows.Err()
}

func (c *Client) enrichCVERecords(ctx context.Context, items []dto.VulnerabilityListItem) error {
	if len(items) == 0 {
		return nil
	}
	ids := exploitLookupIDs(items)
	if len(ids) == 0 {
		return nil
	}
	records, err := c.QueryCVERecords(ctx, ids)
	if err != nil {
		return err
	}
	attachCVERecords(items, records)
	return nil
}

// attachCVERecords attaches SSVC decision points, CWE fallback, and CNA/ADP
// CVSS fallback when OSV did not supply a CVSS vector/score (#527, #408).
func attachCVERecords(items []dto.VulnerabilityListItem, records map[string]cvelist.Record) {
	if len(records) == 0 {
		return
	}
	for i := range items {
		it := &items[i]
		rec, ok := matchCVERecord(*it, records)
		if !ok {
			continue
		}
		if rec.SSVCExploitation != "" || rec.SSVCAutomatable != "" || rec.SSVCTechnicalImpact != "" {
			it.SSVCExploitation = rec.SSVCExploitation
			it.SSVCAutomatable = rec.SSVCAutomatable
			it.SSVCTechnicalImpact = rec.SSVCTechnicalImpact
			it.SSVCDecision = cvelist.SSVCDecision(rec.SSVCExploitation, rec.SSVCAutomatable, rec.SSVCTechnicalImpact)
			if !rec.SSVCTimestamp.IsZero() && rec.SSVCTimestamp.Unix() > 0 {
				it.SSVCTimestamp = rec.SSVCTimestamp.UTC().Format(time.RFC3339)
			}
		}
		if len(it.CWEIDs) == 0 && len(rec.CWEIDs) > 0 {
			it.CWEIDs = append([]string(nil), rec.CWEIDs...)
		}
		if it.CVSSSource == "" {
			switch {
			case rec.CNACVSSVector != "" || rec.CNACVSSScore > 0:
				s := rec.CNACVSSScore
				it.CVSSScore = &s
				it.CVSSVector = rec.CNACVSSVector
				it.CVSSVersion = rec.CNACVSSVersion
				it.CVSSSource = "cna"
			case rec.ADPCVSSVector != "" || rec.ADPCVSSScore > 0:
				s := rec.ADPCVSSScore
				it.CVSSScore = &s
				it.CVSSVector = rec.ADPCVSSVector
				it.CVSSVersion = rec.ADPCVSSVersion
				it.CVSSSource = "adp"
			}
		}
	}
}

func matchCVERecord(it dto.VulnerabilityListItem, records map[string]cvelist.Record) (cvelist.Record, bool) {
	if cve, ok := exploit.NormalizeCVE(it.VulnID); ok {
		if rec, found := records[cve]; found {
			return rec, true
		}
	}
	for _, a := range it.Aliases {
		cve, ok := exploit.NormalizeCVE(a)
		if !ok {
			continue
		}
		if rec, found := records[cve]; found {
			return rec, true
		}
	}
	return cvelist.Record{}, false
}

// applyOSVCVSS extracts the highest-ranked CVSS vector/score from the stored
// OSV severity JSON array so OSV always takes precedence over CNA/ADP fallback.
func applyOSVCVSS(item *dto.VulnerabilityListItem, osvSeverityRaw string) {
	osvSeverityRaw = strings.TrimSpace(osvSeverityRaw)
	if osvSeverityRaw == "" || osvSeverityRaw == "[]" || osvSeverityRaw == "null" {
		return
	}
	var entries []osv.Severity
	if err := json.Unmarshal([]byte(osvSeverityRaw), &entries); err != nil {
		return
	}
	bestRank := 0
	var bestVector, bestVersion string
	var bestScore float64
	hasBestScore := false

	for _, e := range entries {
		rawScore := strings.TrimSpace(e.Score)
		if rawScore == "" {
			continue
		}
		rank, version := classifyOSVCVSS(e.Type, rawScore)
		if rank == 0 {
			continue
		}
		numScore := osvutil.ParseCVSSScore(rawScore)
		var vector string
		if strings.Contains(rawScore, "/") {
			vector = rawScore
		}
		if rank > bestRank || (rank == bestRank && vector != "" && bestVector == "") {
			bestRank = rank
			bestVector = vector
			bestVersion = version
			if numScore >= 0 {
				bestScore = numScore
				hasBestScore = true
			} else if f, err := strconv.ParseFloat(rawScore, 64); err == nil && f >= 0 {
				bestScore = f
				hasBestScore = true
			} else {
				hasBestScore = false
			}
		}
	}

	if bestRank == 0 {
		return
	}
	if hasBestScore {
		s := bestScore
		item.CVSSScore = &s
	}
	item.CVSSVector = bestVector
	item.CVSSVersion = bestVersion
	item.CVSSSource = "osv"
}

func classifyOSVCVSS(typ, score string) (rank int, version string) {
	upperType := strings.ToUpper(strings.TrimSpace(typ))
	upperScore := strings.ToUpper(strings.TrimSpace(score))
	switch {
	case strings.HasPrefix(upperScore, "CVSS:4.0"):
		return 4, "4.0"
	case strings.HasPrefix(upperScore, "CVSS:3.1"):
		return 3, "3.1"
	case strings.HasPrefix(upperScore, "CVSS:3.0"):
		return 2, "3.0"
	case strings.HasPrefix(upperScore, "CVSS:2.0"):
		return 1, "2.0"
	case upperType == "CVSS_V4":
		return 4, "4.0"
	case upperType == "CVSS_V3":
		return 2, "3"
	case upperType == "CVSS_V2":
		return 1, "2.0"
	default:
		return 0, ""
	}
}

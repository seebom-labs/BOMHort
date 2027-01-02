package main

import (
	"context"
	"log"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/internal/privatevuln"
	"github.com/seebom-labs/bomhort/backend/internal/sanitize"
)

// osvChunkSize is the most PURLs one /v1/querybatch request takes.
const osvChunkSize = osv.MaxBatchSize

// vulnSource is the part of the OSV client the scan needs.
type vulnSource interface {
	QueryBatch(ctx context.Context, purls []string) (*osv.BatchResponse, error)
	HydrateVulns(ctx context.Context, ids []string) (map[string]*osv.VulnEntry, error)
}

// scanVulnerabilities returns the findings for purls: osv.dev's, combined
// with the advisory feeds when matcher is non-nil (feed first for the PURL
// prefixes a feed is authoritative for).
//
// osv.dev ids hydration does not return are skipped, not stubbed: the
// cve-refresher inserts them once osv.dev answers. A failed feed lookup is
// an error, so the job is retried rather than storing upstream matches the
// feed may have closed — the refresher never revisits a stored finding.
func scanVulnerabilities(ctx context.Context, src vulnSource, matcher *advisory.Matcher, purls []string) ([]advisory.Finding, error) {
	type vulnPURL struct{ id, purl string }
	var discovered []vulnPURL
	batchRes, err := osv.QueryBatchChunked(ctx, src.QueryBatch, purls, osvChunkSize)
	if err != nil {
		return nil, err
	}
	if len(batchRes.Skipped) > 0 {
		log.Printf("  WARNING: %d malformed PURL(s) skipped (not queried against OSV), e.g. %s (%s)",
			len(batchRes.Skipped),
			sanitize.LogParam(batchRes.Skipped[0].PURL),
			sanitize.LogParam(batchRes.Skipped[0].Reason))
	}
	if len(batchRes.Failed) > 0 {
		log.Printf("  WARNING: %d PURL(s) not checked (OSV query failed), e.g. %s",
			len(batchRes.Failed),
			sanitize.LogParam(batchRes.Failed[0]))
	}
	for j, qr := range batchRes.Results {
		if j >= len(purls) || purls[j] == "" {
			continue
		}
		for _, v := range qr.Vulns {
			discovered = append(discovered, vulnPURL{id: v.ID, purl: purls[j]})
		}
	}

	hits := map[string][]osv.VulnEntry{}
	var order []string
	if len(discovered) > 0 {
		var ids []string
		seen := map[string]struct{}{}
		for _, d := range discovered {
			if _, ok := seen[d.id]; !ok {
				seen[d.id] = struct{}{}
				ids = append(ids, d.id)
			}
		}
		hydrated, err := src.HydrateVulns(ctx, ids)
		if err != nil {
			log.Printf("  WARNING: Hydration failed: %v", err)
		}
		var skipped []string
		for _, d := range discovered {
			h, ok := hydrated[d.id]
			if !ok || h == nil {
				skipped = append(skipped, d.id)
				continue
			}
			if _, ok := hits[d.purl]; !ok {
				order = append(order, d.purl)
			}
			hits[d.purl] = append(hits[d.purl], *h)
		}
		if len(skipped) > 0 {
			log.Printf("  WARNING: %d findings skipped (hydration failed), e.g. %v; cve-refresher will add them",
				len(skipped), skipped[:min(5, len(skipped))])
		}
	}

	if matcher == nil {
		var out []advisory.Finding
		for _, p := range order {
			out = append(out, advisory.FromOSV(p, hits[p])...)
		}
		return out, nil
	}

	findings, err := matcher.Match(ctx, purls, hits)
	if err != nil {
		return nil, err
	}
	if err := advisory.Enrich(ctx, findings, src.HydrateVulns); err != nil {
		log.Printf("  WARNING: severity lookup for advisory-feed findings failed: %v", err)
	}
	return findings, nil
}

// evaluateWorkerVulnerabilities resolves the private vulnerability index from
// privateVulns and evaluates both public OSV and private findings.
func evaluateWorkerVulnerabilities(ctx context.Context, skipOSV bool, src vulnSource, matcher *advisory.Matcher, privateVulns func() *privatevuln.Index, purls []string) ([]advisory.Finding, error) {
	var pvtIdx *privatevuln.Index
	if privateVulns != nil {
		pvtIdx = privateVulns()
	}
	return collectVulnerabilityFindings(ctx, skipOSV, src, matcher, pvtIdx, purls)
}

// collectVulnerabilityFindings gathers public OSV and advisory-feed findings
// (unless skipOSV is set) and always merges active private vulnerability advisories.
func collectVulnerabilityFindings(ctx context.Context, skipOSV bool, src vulnSource, matcher *advisory.Matcher, pvtIdx *privatevuln.Index, purls []string) ([]advisory.Finding, error) {
	var findings []advisory.Finding
	if !skipOSV {
		var err error
		findings, err = scanVulnerabilities(ctx, src, matcher, purls)
		if err != nil {
			return nil, err
		}
	}
	if pvtIdx != nil {
		findings = append(findings, pvtIdx.Match(purls)...)
	}
	return findings, nil
}

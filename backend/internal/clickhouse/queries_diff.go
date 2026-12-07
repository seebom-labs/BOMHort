package clickhouse

import (
	"context"
	"fmt"
	"sort"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

type sbomPackageGraph struct {
	names      []string
	versions   []string
	purls      []string
	relSources []uint32
	relTargets []uint32
	relTypes   []string
}

func (c *Client) querySBOMPackageGraph(ctx context.Context, sbomID string) (*sbomPackageGraph, error) {
	var g sbomPackageGraph
	err := c.Conn.QueryRow(ctx, `
		SELECT
			package_names, package_versions, package_purls,
			rel_source_indices, rel_target_indices, rel_types
		FROM sbom_packages FINAL
		WHERE sbom_id = ?
		LIMIT 1
	`, sbomID).Scan(&g.names, &g.versions, &g.purls, &g.relSources, &g.relTargets, &g.relTypes)
	if err != nil {
		if isNoRows(err) {
			return nil, ErrSBOMNotFound
		}
		return nil, fmt.Errorf("failed to query sbom_packages for %s: %w", sbomID, err)
	}
	return &g, nil
}

func (c *Client) querySBOMVulnPURLs(ctx context.Context, sbomID string) (map[string]string, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT vuln_id, purl
		FROM vulnerabilities FINAL
		WHERE sbom_id = ?
	`, sbomID)
	if err != nil {
		return nil, fmt.Errorf("failed to query vulnerabilities for %s: %w", sbomID, err)
	}
	defer rows.Close()

	out := make(map[string]string)
	for rows.Next() {
		var vid, purl string
		if err := rows.Scan(&vid, &purl); err != nil {
			return nil, err
		}
		out[vid] = purl
	}
	return out, rows.Err()
}

// QuerySBOMDiff computes the package, vulnerability, and dependency-tree
// divergence diff between two SBOMs (#38).
func (c *Client) QuerySBOMDiff(ctx context.Context, sbomIDA, sbomIDB string) (*dto.SBOMDiffResponse, error) {
	ga, err := c.querySBOMPackageGraph(ctx, sbomIDA)
	if err != nil {
		return nil, err
	}
	gb, err := c.querySBOMPackageGraph(ctx, sbomIDB)
	if err != nil {
		return nil, err
	}

	resp := computeSBOMDiff(sbomIDA, sbomIDB, ga, gb)

	vulnsA, err := c.querySBOMVulnPURLs(ctx, sbomIDA)
	if err == nil {
		if vulnsB, err := c.querySBOMVulnPURLs(ctx, sbomIDB); err == nil {
			resp.Vulnerabilities = computeVulnDiff(vulnsA, vulnsB, resp.Changed)
		}
	}
	return resp, nil
}

func computeSBOMDiff(idA, idB string, ga, gb *sbomPackageGraph) *dto.SBOMDiffResponse {
	setA := make(map[string]dto.DiffPackage, len(ga.purls))
	for i, purl := range ga.purls {
		if purl == "" {
			continue
		}
		setA[purl] = dto.DiffPackage{Name: sliceAt(ga.names, i), Version: sliceAt(ga.versions, i), PURL: purl}
	}
	setB := make(map[string]dto.DiffPackage, len(gb.purls))
	for i, purl := range gb.purls {
		if purl == "" {
			continue
		}
		setB[purl] = dto.DiffPackage{Name: sliceAt(gb.names, i), Version: sliceAt(gb.versions, i), PURL: purl}
	}

	unchanged := 0
	var onlyA, onlyB []dto.DiffPackage
	for purl, pkg := range setA {
		if _, ok := setB[purl]; ok {
			unchanged++
		} else {
			onlyA = append(onlyA, pkg)
		}
	}
	for purl, pkg := range setB {
		if _, ok := setA[purl]; !ok {
			onlyB = append(onlyB, pkg)
		}
	}

	// Second pass: match removed/added packages with the same name as version changes.
	byNameA := make(map[string][]dto.DiffPackage)
	for _, p := range onlyA {
		if p.Name != "" {
			byNameA[p.Name] = append(byNameA[p.Name], p)
		}
	}

	var added []dto.DiffPackage
	var changed []dto.ChangedPackage
	matchedA := make(map[string]bool)

	for _, pb := range onlyB {
		if cands := byNameA[pb.Name]; len(cands) > 0 {
			pa := cands[0]
			byNameA[pb.Name] = cands[1:]
			matchedA[pa.PURL] = true
			changed = append(changed, dto.ChangedPackage{
				Name:       pb.Name,
				OldVersion: pa.Version,
				NewVersion: pb.Version,
				OldPURL:    pa.PURL,
				NewPURL:    pb.PURL,
			})
			continue
		}
		added = append(added, pb)
	}

	var removed []dto.DiffPackage
	for _, pa := range onlyA {
		if !matchedA[pa.PURL] {
			removed = append(removed, pa)
		}
	}

	sort.Slice(added, func(i, j int) bool { return added[i].PURL < added[j].PURL })
	sort.Slice(removed, func(i, j int) bool { return removed[i].PURL < removed[j].PURL })
	sort.Slice(changed, func(i, j int) bool { return changed[i].Name < changed[j].Name })

	if added == nil {
		added = []dto.DiffPackage{}
	}
	if removed == nil {
		removed = []dto.DiffPackage{}
	}
	if changed == nil {
		changed = []dto.ChangedPackage{}
	}

	changedPURLs := make(map[string]bool, len(added)+len(changed))
	for _, p := range added {
		changedPURLs[p.PURL] = true
	}
	for _, c := range changed {
		changedPURLs[c.NewPURL] = true
	}

	return &dto.SBOMDiffResponse{
		SBOMIDA:        idA,
		SBOMIDB:        idB,
		Added:          added,
		Removed:        removed,
		Changed:        changed,
		UnchangedCount: unchanged,
		Divergence:     computeDivergence(gb, changedPURLs),
	}
}

func computeDivergence(gb *sbomPackageGraph, changedPURLs map[string]bool) []dto.DivergenceNode {
	n := len(gb.names)
	if n == 0 || len(changedPURLs) == 0 {
		return []dto.DivergenceNode{}
	}

	roots := make(map[int]bool)
	children := make([][]int, n)
	parents := make([]int, n)
	for i := range parents {
		parents[i] = -1
	}

	for i := 0; i < len(gb.relSources) && i < len(gb.relTargets); i++ {
		src := int(gb.relSources[i])
		tgt := int(gb.relTargets[i])
		if src < 0 || src >= n || tgt < 0 || tgt >= n {
			continue
		}
		if sliceAt(gb.relTypes, i) == "DESCRIBES" {
			roots[tgt] = true
			continue
		}
		children[src] = append(children[src], tgt)
		if parents[tgt] == -1 {
			parents[tgt] = src
		}
	}
	if len(roots) == 0 {
		roots[0] = true
	}

	depth := make([]int, n)
	for i := range depth {
		depth[i] = -1
	}
	var queue []int
	for r := range roots {
		depth[r] = 0
		queue = append(queue, r)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, ch := range children[cur] {
			if depth[ch] == -1 {
				depth[ch] = depth[cur] + 1
				queue = append(queue, ch)
			}
		}
	}

	counts := make(map[int]int)
	for i, purl := range gb.purls {
		if !changedPURLs[purl] {
			continue
		}
		anc := i
		for parents[anc] != -1 && !roots[parents[anc]] && depth[parents[anc]] > 0 {
			anc = parents[anc]
		}
		counts[anc]++
	}

	out := make([]dto.DivergenceNode, 0, len(counts))
	for idx, cnt := range counts {
		d := depth[idx]
		if d < 0 {
			d = 0
		}
		out = append(out, dto.DivergenceNode{
			Name:         sliceAt(gb.names, idx),
			PURL:         sliceAt(gb.purls, idx),
			Depth:        d,
			ChangedCount: cnt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Depth != out[j].Depth {
			return out[i].Depth < out[j].Depth
		}
		if out[i].ChangedCount != out[j].ChangedCount {
			return out[i].ChangedCount > out[j].ChangedCount
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func computeVulnDiff(vulnsA, vulnsB map[string]string, changed []dto.ChangedPackage) *dto.VulnDiffSummary {
	changedOld := make(map[string]bool, len(changed))
	for _, c := range changed {
		changedOld[c.OldPURL] = true
	}

	var added, removed, fixed []string
	for vid := range vulnsB {
		if _, ok := vulnsA[vid]; !ok {
			added = append(added, vid)
		}
	}
	for vid, purl := range vulnsA {
		if _, ok := vulnsB[vid]; !ok {
			removed = append(removed, vid)
			if changedOld[purl] {
				fixed = append(fixed, vid)
			}
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(fixed)
	if added == nil {
		added = []string{}
	}
	if removed == nil {
		removed = []string{}
	}
	if fixed == nil {
		fixed = []string{}
	}
	return &dto.VulnDiffSummary{Added: added, Removed: removed, Fixed: fixed}
}

func sliceAt[T any](s []T, i int) T {
	var zero T
	if i >= 0 && i < len(s) {
		return s[i]
	}
	return zero
}

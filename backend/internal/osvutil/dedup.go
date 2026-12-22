package osvutil

import (
	"maps"
	"slices"
	"sort"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

// Deduplicate folds records for one package whose IDs or aliases overlap,
// including transitive overlaps. The most severe record supplies the metadata,
// with CVSS, summary and ID as tie-breakers. Related and upstream are not
// equivalence relations.
func Deduplicate(entries []osv.VulnEntry) []osv.VulnEntry {
	entries = slices.Clone(entries)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	parents := make([]int, len(entries))
	for i := range parents {
		parents[i] = i
	}
	root := func(i int) int {
		for parents[i] != i {
			parents[i] = parents[parents[i]]
			i = parents[i]
		}
		return i
	}
	owners := map[string]int{}
	for i, entry := range entries {
		for _, id := range slices.Concat([]string{entry.ID}, entry.Aliases) {
			if id == "" {
				continue
			}
			if owner, ok := owners[id]; ok {
				a, b := root(i), root(owner)
				if a != b {
					lo, hi := min(a, b), max(a, b)
					parents[hi] = lo
				}
			} else {
				owners[id] = i
			}
		}
	}
	groups := map[int]int{}
	var out []osv.VulnEntry
	representatives := make([]osv.VulnEntry, 0)
	summaries := make([]osv.VulnEntry, 0)
	affected := make([]osv.VulnEntry, 0)
	affectedWithFix := make([]osv.VulnEntry, 0)
	cwes := make([]map[string]struct{}, 0)
	for i, entry := range entries {
		r := root(i)
		n, ok := groups[r]
		if !ok {
			n = len(out)
			groups[r] = n
			out = append(out, entries[r])
			out[n].Aliases = nil
			representatives = append(representatives, entries[r])
			summaries = append(summaries, osv.VulnEntry{})
			affected = append(affected, entries[r])
			affectedWithFix = append(affectedWithFix, osv.VulnEntry{})
			cwes = append(cwes, map[string]struct{}{})
		} else if better(entry, representatives[n]) {
			representatives[n] = entry
		}
		if entry.Summary != "" && (summaries[n].Summary == "" || better(entry, summaries[n])) {
			summaries[n] = entry
		}
		out[n].Aliases = append(out[n].Aliases, entry.Aliases...)
		out[n].Aliases = append(out[n].Aliases, entry.ID)
		if len(entry.Affected) > 0 && (len(affected[n].Affected) == 0 || better(entry, affected[n])) {
			affected[n] = entry
		}
		if hasFixedVersion(entry.Affected) &&
			(len(affectedWithFix[n].Affected) == 0 || better(entry, affectedWithFix[n])) {
			affectedWithFix[n] = entry
		}
		for _, cwe := range ExtractCWEs(entry) {
			cwes[n][cwe] = struct{}{}
		}
	}
	for i := range out {
		aliases := out[i].Aliases
		out[i] = representatives[i]
		out[i].Aliases = aliases
		if len(out[i].Affected) == 0 {
			if len(affectedWithFix[i].Affected) > 0 {
				out[i].Affected = affectedWithFix[i].Affected
			} else {
				out[i].Affected = affected[i].Affected
			}
		} else if !hasFixedVersion(out[i].Affected) && len(affectedWithFix[i].Affected) > 0 {
			out[i].Affected = affectedWithFix[i].Affected
		}
		if out[i].Summary == "" {
			out[i].Summary = summaries[i].Summary
		}
		if len(cwes[i]) > 0 {
			var ids []string
			for id := range cwes[i] {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			out[i].DatabaseSpecific = maps.Clone(out[i].DatabaseSpecific)
			if out[i].DatabaseSpecific == nil {
				out[i].DatabaseSpecific = make(map[string]interface{})
			}
			values := make([]interface{}, len(ids))
			for j, id := range ids {
				values[j] = id
			}
			out[i].DatabaseSpecific["cwe_ids"] = values
		}
		sort.Strings(out[i].Aliases)
		out[i].Aliases = slices.DeleteFunc(slices.Compact(out[i].Aliases), func(id string) bool {
			return id == "" || id == out[i].ID
		})
		if len(out[i].Aliases) == 0 {
			out[i].Aliases = nil
		}
	}
	return out
}

func hasFixedVersion(affected []osv.Affected) bool {
	for _, a := range affected {
		for _, r := range a.Ranges {
			for _, event := range r.Events {
				if event.Fixed != "" {
					return true
				}
			}
		}
	}
	return false
}

func better(a, b osv.VulnEntry) bool {
	rank := func(entry osv.VulnEntry) int {
		switch ClassifySeverity(entry) {
		case "CRITICAL":
			return 4
		case "HIGH":
			return 3
		case "MEDIUM":
			return 2
		default:
			return 1
		}
	}
	if ar, br := rank(a), rank(b); ar != br {
		return ar > br
	}
	as, _, _, aok := extractCVSS(a)
	bs, _, _, bok := extractCVSS(b)
	if aok != bok {
		return aok
	}
	if aok && as != bs {
		return as > bs
	}
	if (a.Summary != "") != (b.Summary != "") {
		return a.Summary != ""
	}
	return a.ID < b.ID
}

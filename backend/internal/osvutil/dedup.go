package osvutil

import (
	"slices"
	"sort"
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

// Deduplicate folds records for one package whose IDs or aliases overlap,
// including transitive overlaps, unless their CVE identities conflict. The
// most severe record supplies the metadata, with CVSS and ID as tie-breakers.
// Related and upstream are not equivalence relations.
func Deduplicate(entries []osv.VulnEntry) []osv.VulnEntry {
	entries = slices.Clone(entries)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	parents := make([]int, len(entries))
	cves := make([]map[string]struct{}, len(entries))
	for i := range parents {
		parents[i] = i
		cves[i] = cveIDs(entries[i])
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
				if a != b && compatibleCVEs(cves[a], cves[b]) {
					lo, hi := min(a, b), max(a, b)
					parents[hi] = lo
					for cve := range cves[hi] {
						cves[lo][cve] = struct{}{}
					}
				}
			} else {
				owners[id] = i
			}
		}
	}
	groups := map[int]int{}
	var out []osv.VulnEntry
	representatives := make([]osv.VulnEntry, 0)
	for i, entry := range entries {
		r := root(i)
		n, ok := groups[r]
		if !ok {
			n = len(out)
			groups[r] = n
			out = append(out, entries[r])
			out[n].Aliases = nil
			representatives = append(representatives, entries[r])
		} else if better(entry, representatives[n]) {
			representatives[n] = entry
		}
		out[n].Aliases = append(out[n].Aliases, entry.Aliases...)
		if entry.ID != out[n].ID {
			out[n].Aliases = append(out[n].Aliases, entry.ID)
		}
	}
	idGroups := map[string]map[int]struct{}{}
	for i, entry := range out {
		for _, id := range slices.Concat([]string{entry.ID}, entry.Aliases) {
			if idGroups[id] == nil {
				idGroups[id] = map[int]struct{}{}
			}
			idGroups[id][i] = struct{}{}
		}
	}
	for i := range out {
		aliases := out[i].Aliases
		out[i] = representatives[i]
		out[i].Aliases = aliases
		sort.Strings(out[i].Aliases)
		out[i].Aliases = slices.DeleteFunc(slices.Compact(out[i].Aliases), func(id string) bool {
			return id == "" || id == out[i].ID || len(idGroups[id]) > 1
		})
	}
	return out
}

func cveIDs(entry osv.VulnEntry) map[string]struct{} {
	ids := map[string]struct{}{}
	for _, id := range slices.Concat([]string{entry.ID}, entry.Aliases, entry.Upstream) {
		for _, cve := range cveNumber.FindAllString(strings.ToUpper(id), -1) {
			ids[cve] = struct{}{}
		}
	}
	return ids
}

func compatibleCVEs(a, b map[string]struct{}) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	for cve := range a {
		if _, ok := b[cve]; ok {
			return true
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

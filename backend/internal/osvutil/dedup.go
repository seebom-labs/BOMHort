package osvutil

import (
	"slices"
	"sort"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

// Deduplicate folds records for one package whose IDs or aliases overlap,
// including transitive overlaps. The lexicographically smallest ID supplies
// the metadata; every other ID remains an alias. Related and upstream are not
// equivalence relations and must not join distinct flaws.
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
				parents[max(a, b)] = min(a, b)
			} else {
				owners[id] = i
			}
		}
	}
	groups := map[int]int{}
	var out []osv.VulnEntry
	for i, entry := range entries {
		r := root(i)
		n, ok := groups[r]
		if !ok {
			n = len(out)
			groups[r] = n
			out = append(out, entries[r])
			out[n].Aliases = nil
		}
		out[n].Aliases = append(out[n].Aliases, entry.Aliases...)
		if entry.ID != out[n].ID {
			out[n].Aliases = append(out[n].Aliases, entry.ID)
		}
	}
	for i := range out {
		sort.Strings(out[i].Aliases)
		out[i].Aliases = slices.DeleteFunc(slices.Compact(out[i].Aliases), func(id string) bool {
			return id == "" || id == out[i].ID
		})
	}
	return out
}

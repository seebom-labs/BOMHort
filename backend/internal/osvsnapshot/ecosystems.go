package osvsnapshot

import (
	"sort"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
)

// RequiredEcosystems returns the OSV exports the given PURLs need, which is
// what a snapshot holds unless OSV_SNAPSHOT_ECOSYSTEMS names them. A distro
// BOMHort cannot evaluate yet (Red Hat) is left out: downloading its export
// would not change the result.
func RequiredEcosystems(purls []string) []string {
	set := map[string]struct{}{}
	for _, p := range purls {
		id, reason := advisory.LocalIdentity(p)
		if id.Ecosystem == "" || reason == advisory.ReasonUnsupportedIdentity {
			continue
		}
		set[id.Ecosystem] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for e := range set {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}

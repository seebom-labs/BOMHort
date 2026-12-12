// Package remediation turns vulnerability findings into ranked upgrade
// options: "upgrade this package to that version and close these findings".
//
// It is pure: no I/O, no database, no clock. The query layer supplies the
// findings and decides what to do with the plan, which keeps the algorithm
// reviewable and lets a later API, CSV export, UI tab or MCP tool share it.
package remediation

import (
	"math"
	"sort"
	"strconv"
	"strings"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/internal/purl"
)

// Finding is one vulnerability finding for one package version.
type Finding struct {
	PURL    string
	Version string
	VulnID  string
	// Severity is the stored label; CVSS refines it when non-zero.
	Severity     string
	CVSS         float64
	KEV          bool
	EPSS         float64
	Depth        uint16
	Reachability string
	// FixedVersion is the stored fallback, used only when the OSV ranges
	// cannot be evaluated for this ecosystem (it is known to be unreliable,
	// #691, hence "estimated").
	FixedVersion string
	// Project and SBOMID are optional provenance used to aggregate options.
	Project string
	SBOMID  string
	// OSVJSON is the full OSV record for this finding.
	OSVJSON []byte
}

// Option is one candidate upgrade and what it closes.
type Option struct {
	PackageKey      string
	PackageName     string
	CurrentVersions []string
	TargetVersion   string
	// UpgradeType is patch, minor, major or unknown, relative to the highest
	// current version.
	UpgradeType string
	// Closes are the distinct vulnerability ids this upgrade closes.
	Closes          []string
	ClosedCount     int
	KEVClosed       int
	ReachableClosed int
	RiskClosed      float64
	// ResidualCount is how many input findings remain after this one upgrade.
	ResidualCount    int
	AffectedProjects []string
	SBOMCount        int
	// Estimated is true when the target came from the stored fixed_version
	// rather than an evaluated OSV range.
	Estimated bool
}

// CandidateFix returns the version that closes f, preferring the OSV range
// that contains the installed version. estimated is true when the range could
// not be evaluated and the stored fixed_version was used instead. ok is false
// when there is no fix to plan.
func CandidateFix(f Finding) (target string, estimated bool, ok bool) {
	if f.Version == "" {
		return "", false, false
	}
	var entry osv.VulnEntry
	if len(f.OSVJSON) > 0 && json.Unmarshal(f.OSVJSON, &entry) == nil {
		if target, evaluated, found := evaluateRanges(entry, f.PURL, f.Version); evaluated {
			return target, false, found
		}
	}
	if f.FixedVersion != "" {
		if cmp, ok := compareVersions(f.PURL, f.Version, f.FixedVersion); ok && cmp < 0 {
			return f.FixedVersion, true, true
		}
	}
	return "", false, false
}

// evaluateRanges finds the smallest fixed version that closes the interval
// containing version. evaluated is false when no matching range could be
// ordered, so the caller may fall back to stored data.
func evaluateRanges(entry osv.VulnEntry, purlString, version string) (target string, evaluated, found bool) {
	p, ok := purl.Parse(purlString)
	if !ok {
		return "", false, false
	}
	partial := false
	for _, affected := range entry.Affected {
		if !matchesAffected(affected, purlString, p) {
			continue
		}
		for _, r := range affected.Ranges {
			cmp := comparatorFor(p.Type, r.Type)
			if cmp == nil {
				partial = true
				continue
			}
			evaluated = true
			if fix, ok := rangeFix(r, version, cmp); ok {
				if target == "" || less(cmp, fix, target) {
					target = fix
				}
			}
		}
	}
	if target != "" {
		return target, evaluated, true
	}
	if evaluated && !partial {
		return "", true, false
	}
	return "", false, false
}

// comparatorFor returns the version order for one range: SEMVER ranges are
// SemVer whatever the ecosystem, ECOSYSTEM ranges only have an order when
// BOMHort has a comparator for the PURL type (apk, deb, rpm).
func comparatorFor(purlType, rangeType string) advisory.CompareFunc {
	switch strings.ToUpper(rangeType) {
	case "SEMVER":
		return advisory.CompareSemver
	case "ECOSYSTEM":
		return advisory.ComparatorFor(purlType)
	}
	return nil
}

// matchesAffected reports whether an OSV affected entry describes this package.
// It prefers the entry's PURL and otherwise compares the name and ecosystem the
// PURL implies (reusing the OSV client's distro mapping where it has one).
func matchesAffected(a osv.Affected, purlString string, p purl.PURL) bool {
	if a.Package.PURL != "" {
		ap, ok := purl.Parse(a.Package.PURL)
		return ok && ap.Key() == p.Key()
	}
	name, ecosystem := packageIdentity(purlString, p)
	if !strings.EqualFold(strings.TrimSpace(a.Package.Name), name) {
		return false
	}
	if a.Package.Ecosystem == "" {
		return true
	}
	if ecosystem == "" {
		// The name matched and we cannot say which ecosystem the PURL is.
		return true
	}
	return ecosystemMatches(a.Package.Ecosystem, ecosystem)
}

// packageIdentity is the OSV name/ecosystem a PURL maps to. The OSV client
// only derives it for distro PURLs, so the language ecosystems are mapped here.
func packageIdentity(purlString string, p purl.PURL) (name, ecosystem string) {
	if q := osv.PURLToQuery(purlString); q.Package.Name != "" {
		return q.Package.Name, q.Package.Ecosystem
	}
	name = p.Name
	if p.Namespace != "" {
		if p.Type == "maven" {
			name = p.Namespace + ":" + p.Name
		} else {
			name = p.Namespace + "/" + p.Name
		}
	}
	return name, ecosystemFor(p.Type)
}

func ecosystemFor(purlType string) string {
	switch purlType {
	case "golang":
		return "Go"
	case "npm":
		return "npm"
	case "maven":
		return "Maven"
	case "pypi":
		return "PyPI"
	case "cargo":
		return "crates.io"
	case "nuget":
		return "NuGet"
	case "composer":
		return "Packagist"
	case "gem":
		return "RubyGems"
	}
	return ""
}

// ecosystemMatches compares ecosystem labels, tolerating a missing distro
// release ("Debian" vs "Debian:12") but not two different releases.
func ecosystemMatches(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	aBase, aRel, aHas := strings.Cut(a, ":")
	bBase, bRel, bHas := strings.Cut(b, ":")
	if !strings.EqualFold(aBase, bBase) {
		return false
	}
	if aHas && bHas {
		return strings.EqualFold(aRel, bRel)
	}
	return true
}

// interval is one [introduced, fixed/last_affected/limit) span of a range.
type interval struct {
	introduced   string
	fixed        string
	lastAffected string
	limit        string
}

// intervals reads OSV's ordered event list into spans. A final introduced
// without a closing event is open-ended (no upgrade can close it).
func intervals(events []osv.Event) []interval {
	var out []interval
	var cur interval
	open := false
	for _, e := range events {
		switch {
		case e.Introduced != "":
			cur = interval{introduced: e.Introduced}
			open = true
		case e.Fixed != "" && open:
			cur.fixed = e.Fixed
			out, cur, open = append(out, cur), interval{}, false
		case e.LastAffected != "" && open:
			cur.lastAffected = e.LastAffected
			out, cur, open = append(out, cur), interval{}, false
		case e.Limit != "" && open:
			cur.limit = e.Limit
			out, cur, open = append(out, cur), interval{}, false
		}
	}
	if open {
		out = append(out, cur)
	}
	return out
}

// rangeFix returns the fixed version of the span containing version.
func rangeFix(r osv.Range, version string, cmp advisory.CompareFunc) (string, bool) {
	for _, iv := range intervals(r.Events) {
		if !contains(iv, version, cmp) {
			continue
		}
		if iv.fixed == "" {
			continue
		}
		if c, ok := cmp(iv.fixed, version); ok && c > 0 {
			return iv.fixed, true
		}
	}
	return "", false
}

func contains(iv interval, version string, cmp advisory.CompareFunc) bool {
	if iv.introduced != "0" && iv.introduced != "" {
		if c, ok := cmp(version, iv.introduced); !ok || c < 0 {
			return false
		}
	}
	switch {
	case iv.fixed != "":
		c, ok := cmp(version, iv.fixed)
		return ok && c < 0
	case iv.lastAffected != "":
		c, ok := cmp(version, iv.lastAffected)
		return ok && c <= 0
	case iv.limit != "":
		c, ok := cmp(version, iv.limit)
		return ok && c < 0
	}
	return true
}

// compareVersions orders two versions of a PURL using the ecosystem's
// comparator, or SemVer when the type has none.
func compareVersions(purlString, a, b string) (int, bool) {
	p, ok := purl.Parse(purlString)
	if ok {
		if cmp := advisory.ComparatorFor(p.Type); cmp != nil {
			return cmp(a, b)
		}
	}
	return advisory.CompareSemver(a, b)
}

func less(cmp advisory.CompareFunc, a, b string) bool {
	c, ok := cmp(a, b)
	return ok && c < 0
}

// Plan groups findings by package and target version, ranks the upgrades by
// the risk they close and returns the residual count for each.
func Plan(findings []Finding) []Option {
	type group struct {
		option        Option
		purlType      string
		current       map[string]bool
		closes        map[string]bool
		projects      map[string]bool
		sboms         map[string]bool
		risk          map[string]float64 // best risk per vuln id
		kev           map[string]bool
		reach         map[string]bool
		closedFinding int
		estimated     bool
	}

	groups := make(map[string]*group)
	total := len(findings)

	for _, f := range findings {
		target, estimated, ok := CandidateFix(f)
		if !ok {
			continue
		}
		p, parsed := purl.Parse(f.PURL)
		key := p.Key()
		if !parsed {
			key = strings.ToLower(f.PURL)
		}
		gk := key + "@" + target
		g := groups[gk]
		if g == nil {
			g = &group{
				option:    Option{PackageKey: key, PackageName: p.Name, TargetVersion: target},
				purlType:  p.Type,
				estimated: estimated,
				current:   map[string]bool{}, closes: map[string]bool{}, projects: map[string]bool{},
				sboms: map[string]bool{}, risk: map[string]float64{},
				kev: map[string]bool{}, reach: map[string]bool{},
			}
			groups[gk] = g
		}
		g.estimated = g.estimated || estimated
		if f.Version != "" {
			g.current[f.Version] = true
		}
		if f.Project != "" {
			g.projects[f.Project] = true
		}
		if f.SBOMID != "" {
			g.sboms[f.SBOMID] = true
		}
		if f.VulnID == "" {
			continue
		}
		g.closes[f.VulnID] = true
		g.closedFinding++
		if r := Risk(f); r > g.risk[f.VulnID] {
			g.risk[f.VulnID] = r
		}
		if f.KEV {
			g.kev[f.VulnID] = true
		}
		if strings.EqualFold(f.Reachability, "reachable") {
			g.reach[f.VulnID] = true
		}
	}

	out := make([]Option, 0, len(groups))
	for _, g := range groups {
		opt := g.option
		opt.CurrentVersions = sortedKeys(g.current)
		opt.Closes = sortedKeys(g.closes)
		opt.ClosedCount = len(opt.Closes)
		opt.KEVClosed = len(g.kev)
		opt.ReachableClosed = len(g.reach)
		for _, r := range g.risk {
			opt.RiskClosed += r
		}
		opt.ResidualCount = total - g.closedFinding
		opt.AffectedProjects = sortedKeys(g.projects)
		opt.SBOMCount = len(g.sboms)
		opt.Estimated = g.estimated
		opt.UpgradeType = upgradeType(highest(opt.CurrentVersions, g.purlType), opt.TargetVersion, g.purlType)
		out = append(out, opt)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].RiskClosed != out[j].RiskClosed {
			return out[i].RiskClosed > out[j].RiskClosed
		}
		if out[i].ClosedCount != out[j].ClosedCount {
			return out[i].ClosedCount > out[j].ClosedCount
		}
		if out[i].PackageKey != out[j].PackageKey {
			return out[i].PackageKey < out[j].PackageKey
		}
		return out[i].TargetVersion < out[j].TargetVersion
	})
	return out
}

// Risk ranks a finding. It is a relative weight, not a probability:
// severity (or numeric CVSS when present), doubled by known exploitation,
// scaled by EPSS (0.5×..1.5×), reachability and dependency directness.
func Risk(f Finding) float64 {
	base := severityWeight(f.Severity)
	if f.CVSS > 0 && f.CVSS <= 10 {
		base = f.CVSS
	}
	if f.KEV {
		base *= 2
	}
	base *= 0.5 + math.Min(math.Max(f.EPSS, 0), 1)
	base *= reachabilityFactor(f.Reachability)
	base *= depthFactor(f.Depth)
	return base
}

func severityWeight(severity string) float64 {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL":
		return 10
	case "HIGH":
		return 7.5
	case "MEDIUM":
		return 5
	case "LOW":
		return 2
	default:
		return 1
	}
}

func reachabilityFactor(reachability string) float64 {
	switch strings.ToLower(strings.TrimSpace(reachability)) {
	case "reachable":
		return 1
	case "not_reachable", "not-reachable":
		return 0.3
	default:
		return 0.6
	}
}

// depthFactor rewards a fix in a package the project pulls in itself. Depth 1
// is a direct dependency; deeper is transitive; 0 means the depth is unknown.
func depthFactor(depth uint16) float64 {
	switch {
	case depth == 0:
		return 0.5
	case depth == 1:
		return 1
	default:
		return 0.7
	}
}

// upgradeType classifies target against the highest current version. Epoch and
// release suffixes stay part of the numeric parts, so a distro epoch bump is a
// major upgrade.
func upgradeType(current, target, purlType string) string {
	if current == "" || target == "" {
		return "unknown"
	}
	if cmp, ok := compareType(purlType, current, target); ok && cmp >= 0 {
		return "unknown"
	}
	a, b := numericParts(current), numericParts(target)
	if len(a) == 0 || len(b) == 0 {
		return "unknown"
	}
	if a[0] != b[0] {
		return "major"
	}
	if len(a) > 1 && len(b) > 1 && a[1] != b[1] {
		return "minor"
	}
	return "patch"
}

func numericParts(v string) []uint64 {
	var out []uint64
	for _, field := range strings.FieldsFunc(v, func(r rune) bool { return r < '0' || r > '9' }) {
		n, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			continue
		}
		out = append(out, n)
	}
	return out
}

// compareType orders two versions with the ecosystem comparator when there is
// one, falling back to SemVer.
func compareType(purlType, a, b string) (int, bool) {
	if cmp := advisory.ComparatorFor(purlType); cmp != nil {
		return cmp(a, b)
	}
	return advisory.CompareSemver(a, b)
}

// highest returns the greatest version by the package's own ordering.
func highest(versions []string, purlType string) string {
	best := ""
	for _, v := range versions {
		if best == "" {
			best = v
			continue
		}
		if c, ok := compareType(purlType, best, v); ok && c < 0 {
			best = v
		}
	}
	return best
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

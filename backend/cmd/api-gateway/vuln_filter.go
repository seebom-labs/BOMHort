package main

import (
	"context"
	"fmt"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/projectgroup"
	tagpkg "github.com/seebom-labs/bomhort/backend/internal/tags"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// vulnFilterFunc reads the ownership filters (#459) of a vulnerability
// listing request. A non-zero status means the request must be answered with
// that status and message instead.
type vulnFilterFunc func(r *http.Request) (f clickhouse.VulnFilter, status int, msg string)

// splitOwnerList splits a comma-separated filter value, dropping blanks.
func splitOwnerList(raw string) ([]string, bool) {
	var out []string
	for _, v := range strings.Split(raw, ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if len(v) > maxOwnerNameLen {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

// parentMembers returns the projects listed under the given parents, the way
// QueryProjectGroups groups them: the parent itself plus every project
// assigned to it, except a project that heads a group of its own.
func parentMembers(parents []string, assignments map[string]projectgroup.Assignment) []string {
	want := map[string]bool{}
	heads := map[string]bool{}
	for _, p := range parents {
		want[p] = true
	}
	for _, a := range assignments {
		heads[a.Parent] = true
	}
	members := append([]string(nil), parents...)
	for project, a := range assignments {
		if want[a.Parent] && !heads[project] && !want[project] {
			members = append(members, project)
		}
	}
	return members
}

// newVulnFilter builds the request parser. ?cluster=, ?namespace=,
// ?project=, ?parent= and ?tag= each take comma-separated values, ORed within
// one parameter and ANDed across parameters.
func newVulnFilter(assignments func(context.Context) (map[string]projectgroup.Assignment, error)) vulnFilterFunc {
	return func(r *http.Request) (clickhouse.VulnFilter, int, string) {
		q := r.URL.Query()
		var f clickhouse.VulnFilter
		var parents []string
		for _, p := range []struct {
			name string
			dst  *[]string
		}{
			{"cluster", &f.Clusters}, {"namespace", &f.Namespaces},
			{"project", &f.Projects}, {"parent", &parents},
		} {
			vals, ok := splitOwnerList(q.Get(p.name))
			if !ok {
				return f, http.StatusBadRequest, fmt.Sprintf("Invalid %s (each value at most %d characters)", p.name, maxOwnerNameLen)
			}
			*p.dst = vals
		}
		f.Tags = tagpkg.Parse(q.Get("tag"))
		originVal, ok := parseOrigin(q.Get("origin"))
		if !ok {
			return f, http.StatusBadRequest, "Invalid origin (expected cluster-scan, ci, registry, vendor, manual)"
		}
		f.Origin = originVal
		cwe, cweOK := parseCWE(q.Get("cwe"))
		if !cweOK {
			return f, http.StatusBadRequest, "Invalid cwe (expected CWE-<number>)"
		}
		f.CWE = cwe
		opts, optStatus, optMsg := parseVulnListOptions(r)
		if optStatus != 0 {
			return f, optStatus, optMsg
		}
		f.MinCVSS = opts.MinCVSS
		f.Sort = opts.Sort
		f.KEVOnly = opts.KEVOnly
		if len(parents) > 0 {
			a, err := assignments(r.Context())
			if err != nil {
				logRequestError(r, "ERROR: resolve parents", err)
				return f, http.StatusInternalServerError, "Failed to resolve parents"
			}
			f.ParentMembers = parentMembers(parents, a)
		}
		return f, 0, ""
	}
}

// vulnLister queries paginated vulnerability listings.
type vulnLister interface {
	QueryVulnerabilities(ctx context.Context, page, pageSize uint64, scope string, filter clickhouse.VulnFilter) (*dto.PaginatedResponse[dto.VulnerabilityListItem], error)
}

// vulnListHandler serves a paginated vulnerability listing; preset pins the
// filter dimension taken from the URL path (cluster or namespace routes).
func vulnListHandler(chClient vulnLister, filter vulnFilterFunc, preset func(r *http.Request, f *clickhouse.VulnFilter) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		scope, ok := parseScope(r.URL.Query().Get("scope"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid scope (expected direct, transitive, root or unknown)")
			return
		}
		reachability, ok := parseReachability(r.URL.Query().Get("reachability"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid reachability (expected reachable, not_reachable, or unknown)")
			return
		}
		exploitOnly, ok := parseExploit(r.URL.Query().Get("exploit"))
		if !ok {
			writeError(w, http.StatusBadRequest, invalidExploitMsg)
			return
		}
		source, ok := parseSource(r.URL.Query().Get("source"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid source (expected private or osv)")
			return
		}
		remStatus, ok := parseRemediationStatus(r.URL.Query().Get("status"))
		if !ok {
			writeError(w, http.StatusBadRequest, invalidStatusMsg)
			return
		}
		f, status, msg := filter(r)
		f.Reachability = reachability
		f.ExploitAvailable = exploitOnly
		f.Source = source
		f.Status = remStatus
		if status == 0 && preset != nil {
			if msg = preset(r, &f); msg != "" {
				status = http.StatusBadRequest
			}
		}
		if status != 0 {
			writeError(w, status, msg)
			return
		}

		resp, err := chClient.QueryVulnerabilities(r.Context(), page, pageSize, scope, f)
		if err != nil {
			logRequestError(r, "ERROR: list vulnerabilities", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch vulnerabilities")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

// pathOwner pins one ownership dimension to the {name} path value.
func pathOwner(kind string, dst func(*clickhouse.VulnFilter) *[]string) func(*http.Request, *clickhouse.VulnFilter) string {
	return func(r *http.Request, f *clickhouse.VulnFilter) string {
		name := r.PathValue("name")
		if name == "" || len(name) > maxOwnerNameLen {
			return "Invalid " + kind + " name"
		}
		// The path names the one value; a second one in ?kind= would either
		// be ignored or empty the result, both surprising.
		if r.URL.Query().Has(kind) {
			return "Set the " + kind + " in the path, not in ?" + kind + "="
		}
		*dst(f) = []string{name}
		return ""
	}
}

// parseReachability validates the ?reachability= parameter (#535).
func parseReachability(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", true
	}
	switch raw {
	case "reachable", "not_reachable", "unknown":
		return raw, true
	default:
		return "", false
	}
}

// invalidExploitMsg answers an ?exploit= value outside parseExploit's vocabulary.
const invalidExploitMsg = "Invalid exploit (expected available)"

// parseExploit validates the optional ?exploit= filter: "available" keeps
// only findings with public exploit code, "" filters nothing.
func parseExploit(raw string) (bool, bool) {
	switch raw {
	case "":
		return false, true
	case "available":
		return true, true
	}
	return false, false
}

// onlyExploitable keeps the findings with public exploit code, for the
// listings that are assembled in full before they are returned.
func onlyExploitable(items []dto.VulnerabilityListItem) []dto.VulnerabilityListItem {
	out := make([]dto.VulnerabilityListItem, 0, len(items))
	for _, it := range items {
		if it.ExploitAvailable {
			out = append(out, it)
		}
	}
	return out
}

// onlySource keeps the findings matching the given advisory source, for
// listings assembled in full before they are returned.
func onlySource(items []dto.VulnerabilityListItem, source string) []dto.VulnerabilityListItem {
	if source == "" {
		return items
	}
	out := make([]dto.VulnerabilityListItem, 0, len(items))
	for _, it := range items {
		if strings.EqualFold(it.AdvisorySource, source) {
			out = append(out, it)
		}
	}
	return out
}

// sbomVulnQuerier loads findings for one SBOM.
type sbomVulnQuerier interface {
	SBOMExists(ctx context.Context, sbomID interface{}) (bool, error)
	QuerySBOMVulnerabilitiesWithOptions(ctx context.Context, sbomID, scope, reachability, cwe string, opts clickhouse.VulnListOptions) ([]dto.VulnerabilityListItem, error)
}

type projectVulnQuerier interface {
	ProjectExists(ctx context.Context, name string) (bool, error)
	QueryProjectVulnerabilitiesWithOptions(ctx context.Context, name string, depScope string, opts clickhouse.VulnListOptions) ([]dto.VulnerabilityListItem, error)
}

func parseVulnListFormat(raw string) (string, bool) {
	switch strings.TrimSpace(raw) {
	case "", "json":
		return "json", true
	case "sarif":
		return "sarif", true
	default:
		return "", false
	}
}

// sbomVulnerabilitiesHandler serves findings for a specific SBOM with optional
// scope, reachability, exploit, CWE, advisory source and CVSS filtering/sorting.
func sbomVulnerabilitiesHandler(querier sbomVulnQuerier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sbomID := r.PathValue("id")
		if !isValidUUID(sbomID) {
			writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
			return
		}
		format, ok := parseVulnListFormat(r.URL.Query().Get("format"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid format (expected json or sarif)")
			return
		}
		var sarifLimit, sarifOffset int
		if format == "sarif" {
			var pageErr string
			sarifLimit, sarifOffset, pageErr = parseSARIFPagination(r)
			if pageErr != "" {
				writeError(w, http.StatusBadRequest, pageErr)
				return
			}
		}
		scope, ok := parseScope(r.URL.Query().Get("scope"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid scope (expected direct, transitive, root or unknown)")
			return
		}
		reachability, ok := parseReachability(r.URL.Query().Get("reachability"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid reachability (expected reachable, not_reachable, or unknown)")
			return
		}
		exploitOnly, ok := parseExploit(r.URL.Query().Get("exploit"))
		if !ok {
			writeError(w, http.StatusBadRequest, invalidExploitMsg)
			return
		}
		cwe, ok := parseCWE(r.URL.Query().Get("cwe"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid cwe (expected CWE-<number>)")
			return
		}
		source, ok := parseSource(r.URL.Query().Get("source"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid source (expected private or osv)")
			return
		}
		opts, optStatus, optMsg := parseVulnListOptions(r)
		if optStatus != 0 {
			writeError(w, optStatus, optMsg)
			return
		}
		if format == "sarif" {
			exists, err := querier.SBOMExists(r.Context(), sbomID)
			if err != nil {
				log.Printf("ERROR: sbom exists check for %s: %v", sanitizeLogParam(sbomID), err)
				writeError(w, http.StatusInternalServerError, "Failed to verify SBOM")
				return
			}
			if !exists {
				writeError(w, http.StatusNotFound, "SBOM not found")
				return
			}
		}
		vulns, err := querier.QuerySBOMVulnerabilitiesWithOptions(r.Context(), sbomID, scope, reachability, cwe, opts)
		if err != nil {
			log.Printf("ERROR: sbom vulns for %s: %v", sanitizeLogParam(sbomID), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch SBOM vulnerabilities")
			return
		}
		if exploitOnly {
			vulns = onlyExploitable(vulns)
		}
		vulns = onlySource(vulns, source)
		if format == "sarif" {
			writeSARIFSlice(w, r, vulns, "bomhort-sbom-"+sbomID+".sarif", sarifLimit, sarifOffset)
			return
		}
		writeJSON(w, http.StatusOK, vulns)
	}
}

// projectVulnerabilitiesHandler serves findings aggregated across a project's SBOMs.
func projectVulnerabilitiesHandler(querier projectVulnQuerier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := sanitizeProjectName(r.PathValue("name"))
		if name == "" {
			writeError(w, http.StatusBadRequest, "Invalid project name")
			return
		}
		format, ok := parseVulnListFormat(r.URL.Query().Get("format"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid format (expected json or sarif)")
			return
		}
		var sarifLimit, sarifOffset int
		if format == "sarif" {
			var pageErr string
			sarifLimit, sarifOffset, pageErr = parseSARIFPagination(r)
			if pageErr != "" {
				writeError(w, http.StatusBadRequest, pageErr)
				return
			}
		}
		scope, ok := parseScope(r.URL.Query().Get("scope"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid scope (expected direct, transitive, root or unknown)")
			return
		}
		exploitOnly, ok := parseExploit(r.URL.Query().Get("exploit"))
		if !ok {
			writeError(w, http.StatusBadRequest, invalidExploitMsg)
			return
		}
		source, ok := parseSource(r.URL.Query().Get("source"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid source (expected private or osv)")
			return
		}
		opts, optStatus, optMsg := parseVulnListOptions(r)
		if optStatus != 0 {
			writeError(w, optStatus, optMsg)
			return
		}
		if format == "sarif" {
			exists, err := querier.ProjectExists(r.Context(), name)
			if err != nil {
				logRequestErrorf(r, "ERROR: project exists check for %s: %v", sanitizeLogParam(name), err)
				writeError(w, http.StatusInternalServerError, "Failed to verify project")
				return
			}
			if !exists {
				writeError(w, http.StatusNotFound, "Project not found")
				return
			}
		}
		items, err := querier.QueryProjectVulnerabilitiesWithOptions(r.Context(), name, scope, opts)
		if err != nil {
			logRequestErrorf(r, "ERROR: project vulnerabilities for %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch project vulnerabilities")
			return
		}
		if exploitOnly {
			items = onlyExploitable(items)
		}
		items = onlySource(items, source)
		if format == "sarif" {
			safeName := strings.ReplaceAll(name, "/", "_")
			writeSARIFSlice(w, r, items, "bomhort-project-"+safeName+".sarif", sarifLimit, sarifOffset)
			return
		}
		writeJSON(w, http.StatusOK, items)
	}
}

// parseCWE validates and normalises the ?cwe= parameter (#409): one weakness
// class, case-insensitive, stored as CWE-<number> — the form ExtractCWEs
// writes and the SQL backfill kept from the OSV records.
func parseCWE(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", true
	}
	upper := strings.ToUpper(raw)
	if !strings.HasPrefix(upper, "CWE-") {
		upper = "CWE-" + upper
	}
	number := strings.TrimPrefix(upper, "CWE-")
	if number == "" {
		return "", false
	}
	for _, r := range number {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	return upper, true
}

// parseSource validates the optional ?source= filter ("private", "osv", or feed name).
func parseSource(raw string) (string, bool) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return "", true
	}
	if len(raw) > 64 {
		return "", false
	}
	for _, r := range raw {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' && r != '.' {
			return "", false
		}
	}
	return raw, true
}

const (
	invalidMinCVSSMsg = "Invalid min_cvss (expected a number between 0 and 10)"
	invalidSortMsg    = "Invalid sort (expected severity, cvss_score or epss_score)"
)

func parseMinCVSS(raw string) (*float32, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, true
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 10 {
		return nil, false
	}
	v := float32(f)
	return &v, true
}

func parseVulnSort(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	switch raw {
	case "", "severity":
		return "", true
	case "cvss_score", "epss_score":
		return raw, true
	default:
		return "", false
	}
}

const invalidKEVMsg = "Invalid kev (expected true or false)"

type kevStatusQuerier interface {
	QueryKEVStatus(ctx context.Context, enabled bool) (*dto.KEVStatusResponse, error)
}

func kevStatusHandler(enabled bool, q kevStatusQuerier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resp, err := q.QueryKEVStatus(r.Context(), enabled)
		if err != nil {
			log.Printf("ERROR: KEV status: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to query KEV status")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func parseKEV(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "false":
		return false, true
	case "true":
		return true, true
	default:
		return false, false
	}
}

func parseVulnListOptions(r *http.Request) (clickhouse.VulnListOptions, int, string) {
	q := r.URL.Query()
	var opts clickhouse.VulnListOptions
	minCVSS, ok := parseMinCVSS(q.Get("min_cvss"))
	if !ok {
		return opts, http.StatusBadRequest, invalidMinCVSSMsg
	}
	sortBy, ok := parseVulnSort(q.Get("sort"))
	if !ok {
		return opts, http.StatusBadRequest, invalidSortMsg
	}
	kevOnly, ok := parseKEV(q.Get("kev"))
	if !ok {
		return opts, http.StatusBadRequest, invalidKEVMsg
	}
	opts.MinCVSS = minCVSS
	opts.Sort = sortBy
	opts.KEVOnly = kevOnly
	return opts, 0, ""
}

package clickhouse

import (
	"context"
	"errors"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"
)

// Integration smoke test: execute every read query against a real ClickHouse.
//
// Why this exists: the queries in this package are only ever type-checked, not
// planned. Two classes of defect therefore reach production untouched by the
// unit tests —
//
//   - projection/Scan arity drift (covered statically by
//     query_scan_contract_test.go, but only for literal single-SELECT queries),
//   - semantic SQL errors: unknown columns, and aliases that shadow a column
//     referenced across a JOIN boundary, which ClickHouse resolves recursively
//     and rejects with "aggregate function … is found inside another aggregate
//     function".
//
// Both shipped: the SBOM detail view (#332/#347) and /sboms/{id}/vulnerabilities
// (#350/#351) returned 500 for every request until a manual run caught them.
//
// The test runs against the schema created by db/migrations and asserts only
// that each query *plans and executes*; an empty database is enough, because
// the failure mode is the server rejecting the query, not the data.
//
// Skipped unless CLICKHOUSE_HOST is set:
//
//	make dev-up   # or any ClickHouse with the migrations applied
//	CLICKHOUSE_HOST=localhost go test ./internal/clickhouse/ -run TestQueriesExecute
func testClient(t *testing.T) *Client {
	t.Helper()

	host := os.Getenv("CLICKHOUSE_HOST")
	if host == "" {
		t.Skip("CLICKHOUSE_HOST not set — skipping query smoke test (see file comment)")
	}
	port := os.Getenv("CLICKHOUSE_PORT")
	if port == "" {
		port = "9000"
	}
	db := os.Getenv("CLICKHOUSE_DATABASE")
	if db == "" {
		db = "bomhort"
	}

	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{host + ":" + port},
		Auth: clickhouse.Auth{
			Database: db,
			Username: envOr("CLICKHOUSE_USER", "default"),
			Password: os.Getenv("CLICKHOUSE_PASSWORD"),
		},
		DialTimeout: 5 * time.Second,
		// The api-gateway's production limits, so a query that only works
		// unbounded fails here too.
		Settings: querySettings(&config.Config{ClickHouseMaxExecutionTime: 30, ClickHouseMaxMemoryUsage: 512 << 20}),
	})
	if err != nil {
		t.Fatalf("failed to open ClickHouse connection: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := conn.Ping(ctx); err != nil {
		t.Fatalf("ClickHouse at %s:%s is not reachable: %v", host, port, err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	return &Client{Conn: conn}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// TestQueriesExecute runs every read query once. A query that cannot be
// planned fails here instead of in production.
func TestQueriesExecute(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	// Any UUID works: the point is that the server accepts the query, and an
	// empty result exercises the same plan as a populated one.
	someID := uuid.New().String()

	cases := []struct {
		name string
		run  func() error
	}{
		{"QueryDashboardStats", func() error { _, err := c.QueryDashboardStats(ctx, VulnFilter{}); return err }},
		// A scope without SBOMs must not average to NaN: avg over no rows is
		// NaN in ClickHouse, and encoding/json cannot encode it, which left
		// the dashboard with an empty 200 response.
		{"QueryDashboardStats/no matching SBOM", func() error {
			s, err := c.QueryDashboardStats(ctx, VulnFilter{Clusters: []string{"no-such-cluster-" + someID}})
			if err == nil && math.IsNaN(s.AverageQualityScore) {
				return errors.New("average_quality_score is NaN for an empty scope")
			}
			return err
		}},
		{"QueryTrend", func() error {
			day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			_, err := c.QueryTrend(ctx, VulnFilter{}, []time.Time{day, day.AddDate(0, 0, 1)}, day.AddDate(0, 0, 2))
			return err
		}},
		{"QueryTrend/scoped", func() error {
			day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			_, err := c.QueryTrend(ctx, VulnFilter{
				Clusters: []string{"c-" + someID}, Namespaces: []string{"n"},
				Projects: []string{"p"}, Tags: []string{"t"},
			}, []time.Time{day}, day.AddDate(0, 1, 0))
			return err
		}},
		{"QueryProjectTrend", func() error {
			_, err := c.QueryProjectTrend(ctx, "no-such-project-"+someID)
			if errors.Is(err, ErrSBOMNotFound) {
				return nil
			}
			return err
		}},
		// QueryProjectTrend stops before its other queries when the project
		// has no SBOM, so on an empty database they are run directly.
		{"QueryProjectTrend/findings, packages, violations", func() error {
			owner, args := ownerPredicate(VulnFilter{Projects: []string{"p-" + someID}}, false)
			where := " WHERE " + owner
			if _, err := c.trendPerSBOM(ctx, trendPackagesSQL(where), args, "packages"); err != nil {
				return err
			}
			if _, err := c.trendPerSBOM(ctx, trendViolationsSQL(where), args, "license violations"); err != nil {
				return err
			}
			rows, err := c.Conn.Query(ctx, trendFindingsSQL(where), append(append([]any{}, args...), args...)...)
			if err != nil {
				return err
			}
			return rows.Close()
		}},
		{"QueryQualityStats", func() error {
			s, err := c.QueryQualityStats(ctx)
			if err == nil && math.IsNaN(s.AverageQualityScore) {
				return errors.New("average_quality_score is NaN")
			}
			return err
		}},
		{"QueryOrigins", func() error { _, err := c.QueryOrigins(ctx); return err }},
		{"QuerySBOMs", func() error { _, err := c.QuerySBOMs(ctx, 1, 10, "", "", "", "", "", "", "", 0); return err }},
		{"QuerySBOMs/search", func() error { _, err := c.QuerySBOMs(ctx, 1, 10, "test", "", "", "", "", "", "", 0); return err }},
		{"QuerySBOMs/project", func() error { _, err := c.QuerySBOMs(ctx, 1, 10, "", "payment-api", "", "", "", "", "", 0); return err }},
		{"QuerySBOMs/project+search", func() error { _, err := c.QuerySBOMs(ctx, 1, 10, "v1", "payment-api", "", "", "", "", "", 0); return err }},
		{"QuerySBOMs/origin", func() error { _, err := c.QuerySBOMs(ctx, 1, 10, "", "", "", "ci", "", "", "", 0); return err }},
		{"QuerySBOMs/image filters", func() error {
			_, err := c.QuerySBOMsByImage(ctx, 1, 10, "", "", "", "", "", "", "", 0, "sha256:"+strings.Repeat("a", 64), "ghcr.io/acme")
			return err
		}},
		{"QueryImages", func() error { _, err := c.QueryImages(ctx, 1, 10); return err }},
		{"QueryImages/overflow page", func() error {
			resp, err := c.QueryImages(ctx, ^uint64(0), 2)
			if err != nil {
				return err
			}
			if len(resp.Data) != 0 {
				return errors.New("overflow page returned images")
			}
			return nil
		}},
		{"QueryImage", func() error {
			_, err := c.QueryImage(ctx, "sha256:"+strings.Repeat("a", 64), 1, 10)
			if errors.Is(err, ErrImageNotFound) {
				return nil
			}
			return err
		}},
		{"ImageExists", func() error {
			_, err := c.ImageExists(ctx, "sha256:"+strings.Repeat("a", 64))
			return err
		}},
		{"QuerySBOMDetail", func() error { _, err := c.QuerySBOMDetail(ctx, someID); return err }},
		{"QuerySBOMSource", func() error {
			_, _, _, err := c.QuerySBOMSource(ctx, someID)
			if errors.Is(err, ErrSBOMNotFound) {
				return nil
			}
			return err
		}},
		{"QuerySBOMVulnerabilities", func() error { _, err := c.QuerySBOMVulnerabilities(ctx, someID, "", "", ""); return err }},
		{"QuerySBOMVulnerabilitiesWithOptions/cvss", func() error {
			min := float32(7.0)
			_, err := c.QuerySBOMVulnerabilitiesWithOptions(ctx, someID, "", "", "", VulnListOptions{MinCVSS: &min, Sort: "cvss_score"})
			return err
		}},
		{"QuerySBOMLicenses", func() error { _, err := c.QuerySBOMLicenses(ctx, someID); return err }},
		{"QuerySBOMVEXStatements", func() error { _, err := c.QuerySBOMVEXStatements(ctx, someID); return err }},
		{"QuerySBOMDependencies", func() error { _, err := c.QuerySBOMDependencies(ctx, someID); return err }},
		// License provenance (#439, migration 024) and the unapproved category.
		{"QueryLicenseCompliance", func() error { _, err := c.QueryLicenseCompliance(ctx, ""); return err }},
		{"QueryLicenseCompliance(license)", func() error { _, err := c.QueryLicenseCompliance(ctx, "MIT"); return err }},
		{"QueryLicenseSources", func() error { _, err := c.QueryLicenseSources(ctx); return err }},
		{"QueryProjectsWithLicenseViolations", func() error { _, err := c.QueryProjectsWithLicenseViolations(ctx, nil); return err }},
		{"QueryProjectLicenseViolationSummaries", func() error { _, err := c.QueryProjectLicenseViolationSummaries(ctx, nil, ""); return err }},
		// The batched form an empty database never reaches through the summary.
		{"scanLicenseViolations/ids", func() error {
			return c.scanLicenseViolations(ctx, nil, []string{someID}, func(*sbomViolations) error { return nil })
		}},
		{"packageScopesFor", func() error { _, err := c.packageScopesFor(ctx, map[string][]string{someID: {"x"}}); return err }},
		{"violationScopesFor", func() error { _, err := c.violationScopesFor(ctx, []string{someID}); return err }},
		{"QueryVulnerabilities", func() error { _, err := c.QueryVulnerabilities(ctx, 1, 10, "", VulnFilter{}); return err }},
		{"QueryVulnerabilities/origin", func() error { _, err := c.QueryVulnerabilities(ctx, 1, 10, "", VulnFilter{Origin: "ci"}); return err }},
		{"QueryVulnerabilities/cvss", func() error {
			min := float32(7.0)
			_, err := c.QueryVulnerabilities(ctx, 1, 10, "", VulnFilter{MinCVSS: &min, Sort: "cvss_score"})
			return err
		}},
		{"QueryCVSSBackfillKeysPage", func() error {
			_, err := c.QueryCVSSBackfillKeysPage(ctx, nil, 10)
			return err
		}},
		{"QueryCVSSBackfillKeysPage/cursor", func() error {
			_, err := c.QueryCVSSBackfillKeysPage(ctx, &CVSSBackfillKey{SBOMID: uuid.New(), VulnID: "CVE-2026-0001", PURL: "pkg:golang/x@v1.0.0"}, 10)
			return err
		}},
		{"QueryVulnerabilitiesByKeys", func() error {
			_, err := c.QueryVulnerabilitiesByKeys(ctx, []CVSSBackfillKey{{SBOMID: uuid.New(), VulnID: "CVE-2026-0001", PURL: "pkg:golang/x@v1.0.0"}})
			return err
		}},
		{"HasDataMigration", func() error {
			_, err := c.HasDataMigration(ctx, "038_backfill_vulnerability_cvss_v4")
			return err
		}},
		{"QueryVEXStatements", func() error { _, err := c.QueryVEXStatements(ctx, 1, 10); return err }},
		// Package-wide aggregations: read sbom_packages alone (see packageProjectKey).
		{"QueryDependencyStats", func() error { _, err := c.QueryDependencyStats(ctx, 10); return err }},
		{"QueryVersionSkew", func() error { _, err := c.QueryVersionSkew(ctx, 1, 10, ""); return err }},
		{"QueryVersionSkew/search", func() error { _, err := c.QueryVersionSkew(ctx, 1, 10, "yaml"); return err }},
		{"QueryDependencySearch", func() error { _, err := c.QueryDependencySearch(ctx, "yaml", 1, 10); return err }},
		{"QueryPackageDetail", func() error { _, err := c.QueryPackageDetail(ctx, "gopkg.in/yaml.v3", 1, 10); return err }},
		{"QueryAffectedProjectsByCVE", func() error { _, err := c.QueryAffectedProjectsByCVE(ctx, "CVE-2024-45338", VulnFilter{}); return err }},
		{"QueryGlobalSearch", func() error { _, err := c.QueryGlobalSearch(ctx, "yaml", 5); return err }},
		{"QueryClusters", func() error { _, err := c.QueryClusters(ctx); return err }},
		{"QueryClusterSBOMs", func() error { _, err := c.QueryClusterSBOMs(ctx, "test", 1, 10, "", "", "", ""); return err }},
		{"QueryNamespaces", func() error { _, err := c.QueryNamespaces(ctx, ""); return err }},
		{"QueryNamespaces/cluster", func() error { _, err := c.QueryNamespaces(ctx, "prod-eu"); return err }},
		{"QueryNamespaceStats", func() error { _, err := c.QueryNamespaceStats(ctx, "payments", ""); return err }},
		{"QueryNamespaceSBOMs", func() error { _, err := c.QueryNamespaceSBOMs(ctx, "payments", "", "", 1, 10); return err }},
		{"QueryFleetTree", func() error { _, err := c.QueryFleetTree(ctx, ""); return err }},
		{"QueryProjects", func() error { _, err := c.QueryProjects(ctx, 1, 10, "", "", ""); return err }},
		{"QueryProjects/tag", func() error { _, err := c.QueryProjects(ctx, 1, 10, "", "sandbox", ""); return err }},
		{"QueryProjects/origin", func() error { _, err := c.QueryProjects(ctx, 1, 10, "", "", "ci"); return err }},
		{"QueryTags", func() error { _, err := c.QueryTags(ctx); return err }},
		// Parent grouping (internal/projectgroup).
		{"QueryProjectSignals", func() error { _, err := c.QueryProjectSignals(ctx); return err }},
		{"QueryProjectGroups", func() error { _, err := c.QueryProjectGroups(ctx, nil, 1, 10, "", "", ""); return err }},
		{"QueryProjectGroups/search+tag", func() error { _, err := c.QueryProjectGroups(ctx, nil, 1, 10, "argo", "sandbox", ""); return err }},
		{"QueryProjectGroups/origin", func() error { _, err := c.QueryProjectGroups(ctx, nil, 1, 10, "", "", "ci"); return err }},
		// Project read model (#398). The detail query returns ErrSBOMNotFound
		// for an unknown name, which isEmptyResult accepts.
		{"QueryProjectDetail", func() error { _, err := c.QueryProjectDetail(ctx, "no-such-project"); return err }},
		{"QueryProjectSBOMs", func() error { _, err := c.QueryProjectSBOMs(ctx, "no-such-project", 1, 10); return err }},
		{"QueryProjectSBOMIDByVersion", func() error {
			_, err := c.QueryProjectSBOMIDByVersion(ctx, "no-such-project", "1.0.0")
			return err
		}},
		{"QueryProjectBadgeStats", func() error {
			_, err := c.QueryProjectBadgeStats(ctx, "no-such-project", "")
			return err
		}},
		// Transparency Exchange API (TEA Beta 2, #534).
		{"QueryTEAProducts", func() error { _, _, err := c.QueryTEAProducts(ctx, 1, 10); return err }},
		{"QueryTEAProductByName", func() error {
			_, err := c.QueryTEAProductByName(ctx, "payment-api")
			if errors.Is(err, ErrSBOMNotFound) {
				return nil
			}
			return err
		}},
		{"QueryTEAAllReleases", func() error { _, _, err := c.QueryTEAAllReleases(ctx, 1, 10); return err }},
		{"QueryTEAReleasesByProject", func() error { _, _, err := c.QueryTEAReleasesByProject(ctx, "payment-api", 1, 10); return err }},
		{"QueryTEAReleaseBySBOMID", func() error {
			_, err := c.QueryTEAReleaseBySBOMID(ctx, someID)
			if errors.Is(err, ErrSBOMNotFound) {
				return nil
			}
			return err
		}},
		{"QueryTEAReleasesByPURL", func() error { _, err := c.QueryTEAReleasesByPURL(ctx, "pkg:golang/test@1.0"); return err }},
		{"QueryTEAVEXStatementsCount", func() error { _, err := c.QueryTEAVEXStatementsCount(ctx, someID); return err }},
		{"QueryProjectVulnerabilities", func() error { _, err := c.QueryProjectVulnerabilities(ctx, "no-such-project", ""); return err }},
		{"QueryProjectVulnerabilitiesWithOptions/cvss", func() error {
			min := float32(7.0)
			_, err := c.QueryProjectVulnerabilitiesWithOptions(ctx, "no-such-project", "", VulnListOptions{MinCVSS: &min, Sort: "cvss_score"})
			return err
		}},
		{"QueryProjectPackages", func() error { _, err := c.QueryProjectPackages(ctx, "no-such-project", 1, 10, ""); return err }},
		{"QueryProjectPackages/search", func() error { _, err := c.QueryProjectPackages(ctx, "no-such-project", 1, 10, "curl"); return err }},
		// The archived-repo pair shipped broken three times: once semantically
		// (a LIKE that could never match gopkg.in/yaml.v3 against go-yaml/yaml),
		// once as a plain type error ClickHouse only raises at plan time, and
		// once by exceeding max_memory_usage with a per-row SQL mapping.
		{"QueryArchivedPackages", func() error { _, err := c.QueryArchivedPackages(ctx, ""); return err }},
		{"QueryArchivedRepos", func() error { _, err := c.QueryArchivedRepos(ctx, 1, 20); return err }},
		{"QueryArchivedReposInUse", func() error { _, err := c.QueryArchivedReposInUse(ctx); return err }},
		{"ResolveSBOMByProductRef", func() error {
			_, err := c.ResolveSBOMByProductRef(ctx, "https://github.com/example-org/example-app")
			return err
		}},
		// License discrepancies and attribution notices (#530).
		{"QueryLicenseDiscrepancies", func() error { _, err := c.QueryLicenseDiscrepancies(ctx, "", "", "", "", "", 1, 10); return err }},
		{"QuerySBOMPackagesForNotice", func() error { _, _, err := c.QuerySBOMPackagesForNotice(ctx, someID); return err }},
		{"QueryProjectPackagesForNotice", func() error { _, _, err := c.QueryProjectPackagesForNotice(ctx, "no-such-project", ""); return err }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); err != nil && !isEmptyResult(err) {
				t.Errorf("query failed against a real ClickHouse: %v", err)
			}
		})
	}
}

// isEmptyResult reports whether err only means "this row does not exist".
// Single-row queries surface that as an error, but the query itself planned
// and executed — which is all this test asserts. QuerySBOMDetail maps the
// condition to ErrSBOMNotFound so the gateway can answer 404 instead of 500.
func isEmptyResult(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrSBOMNotFound) || strings.Contains(err.Error(), "no rows in result set")
}

// TestSBOMDetailProjectionMatchesScan is the regression guard for #332/#347:
// the detail query gained source_repo/source_ref in the Scan but not in the
// projection, so every request 500'd with
// "expected 6 destination arguments in Scan, not 8".
func TestSBOMDetailProjectionMatchesScan(t *testing.T) {
	c := testClient(t)
	_, err := c.QuerySBOMDetail(context.Background(), uuid.New().String())
	if err != nil && !isEmptyResult(err) {
		t.Fatalf("SBOM detail query broken: %v", err)
	}
}

// TestSBOMVulnerabilitiesVEXJoin is the regression guard for #350/#351: the
// scoped-VEX join aliased argMax results after the columns they read, which
// ClickHouse resolves recursively across the JOIN and rejects with
// "aggregate function ... is found inside another aggregate function".
func TestSBOMVulnerabilitiesVEXJoin(t *testing.T) {
	c := testClient(t)
	_, err := c.QuerySBOMVulnerabilities(context.Background(), uuid.New().String(), "", "", "")
	if err != nil && !isEmptyResult(err) {
		t.Fatalf("SBOM vulnerabilities query broken: %v", err)
	}
}

// TestClusterSBOMsQuery is the regression guard for the cluster listing, which
// used "FROM sboms FINAL AS s" — invalid ClickHouse ("Syntax error ... AS s").
// The endpoint returned 500 for every request; no unit test executed it.
func TestClusterSBOMsQuery(t *testing.T) {
	c := testClient(t)
	if _, err := c.QueryClusterSBOMs(context.Background(), "any-cluster", 1, 10, "", "", "", ""); err != nil {
		t.Fatalf("cluster SBOM listing broken: %v", err)
	}
}

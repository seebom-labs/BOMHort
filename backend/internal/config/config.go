package config

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/apikey"
	"github.com/seebom-labs/bomhort/backend/internal/epss"
	"github.com/seebom-labs/bomhort/backend/internal/exploit"
	"github.com/seebom-labs/bomhort/backend/internal/ingestpath"
	"github.com/seebom-labs/bomhort/backend/internal/kev"
	"github.com/seebom-labs/bomhort/backend/internal/origin"
	"github.com/seebom-labs/bomhort/backend/internal/osvsnapshot"
	"github.com/seebom-labs/bomhort/backend/internal/tags"
)

// S3BucketConfig holds the configuration for a single S3 bucket source.
// Note: this is a separate, hand-maintained struct — not a type alias for
// s3.BucketConfig — so any new field added there (like SkipScan below) must
// also be added here and threaded through the manual field-by-field
// conversion in each cmd/*/main.go that builds an s3.BucketConfig from it.
type S3BucketConfig struct {
	Name         string `json:"name"`
	Endpoint     string `json:"endpoint"`
	Region       string `json:"region"`
	AccessKey    string `json:"accessKey"`
	SecretKey    string `json:"secretKey"`
	Prefix       string `json:"prefix"`
	UsePathStyle bool   `json:"usePathStyle"`
	UseSSL       *bool  `json:"useSSL"`
	Cluster      string `json:"cluster"` // Optional: override ClusterName for this bucket
	// Namespace/Project (#138, #57) optionally pin every object in this
	// bucket to one namespace/project, for the common case of a bucket per
	// team. Being explicit configuration, they outrank both the global
	// NAMESPACE/PROJECT defaults and anything derived from the object key.
	Namespace string `json:"namespace,omitempty"`
	Project   string `json:"project,omitempty"`
	// Origin (#455) optionally sets the origin for all SBOMs in this bucket:
	// cluster-scan, ci, registry, vendor, manual.
	Origin string `json:"origin,omitempty"`
	// Parent pins every object in this bucket to one parent (product), for
	// a bucket per product. Explicit configuration, so it outranks the
	// global PARENT, the "parent" path-layout token and every automatic
	// grouping signal.
	Parent string `json:"parent,omitempty"`
	// PathLayout overrides INGEST_PATH_LAYOUT for this bucket, for fleets
	// where buckets are organised differently (e.g. one laid out
	// "cluster/namespace/project", another flat).
	PathLayout string `json:"pathLayout,omitempty"`
	// Tags (#357) label every object in this bucket with deployment-neutral
	// grouping labels, e.g. ["sandbox-applications"] for a bucket holding a
	// foundation's sandbox project SBOMs. Unlike Namespace/Project these are
	// additive rather than an override: bucket tags are merged with the
	// global TAGS default, because a bucket saying "these are sandbox apps"
	// does not contradict an instance-wide "these are all CNCF" label.
	Tags []string `json:"tags,omitempty"`
	// SkipScan designates this bucket as the push-model upload target (#135):
	// excluded from the ingestion-watcher's ListObjects scan, but still used
	// for GetObject/PutObject. See s3.BucketConfig.SkipScan for why this
	// matters (ETag-vs-SHA256 dedup mismatch).
	SkipScan bool `json:"skipScan,omitempty"`
}

// Config holds all configuration values, read from environment variables.
type Config struct {
	// ClickHouse connection
	ClickHouseHost       string
	ClickHousePort       int
	ClickHouseDatabase   string
	ClickHouseUser       string
	ClickHousePassword   string
	ClickHouseSecure     bool   // Enable TLS for ClickHouse connection (CLICKHOUSE_SECURE)
	ClickHouseSkipVerify bool   // Skip TLS certificate verification (CLICKHOUSE_SKIP_VERIFY)
	ClickHouseCAFile     string // Path to custom CA cert file (CLICKHOUSE_CA_FILE)
	ClickHouseCertFile   string // Path to client certificate file (CLICKHOUSE_CERT_FILE)
	ClickHouseKeyFile    string // Path to client private key file (CLICKHOUSE_KEY_FILE)

	// Per-query limits sent as ClickHouse session settings on every query of
	// this process (#344-I). 0 means "not set": the server or user profile
	// decides. Only the API gateway gets them by default (Helm
	// apiGateway.queryLimits): interactive reads must not starve the rest,
	// while worker inserts, the CVE refresh and migrations legitimately run
	// long and must not be cut off.
	ClickHouseMaxExecutionTime int   // seconds, max_execution_time
	ClickHouseMaxMemoryUsage   int64 // bytes, max_memory_usage
	ClickHouseMaxThreads       int   // max_threads

	// SBOM source directory (local filesystem)
	SBOMDir string
	// SBOMDirDisabled (SBOM_DIR_DISABLED) says SBOMDir is not a directory the
	// ingestion watcher, the parsing workers and the API gateway share. The
	// Helm chart sets it when it mounts no sbom-data volume
	// (sbomSource.enabled=false, #590). SBOMDir is then only a path in each
	// pod's own filesystem, where a file one pod writes is invisible to the
	// others — so the watcher does not scan it, the workers do not open job
	// files from it and the gateway does not store push uploads in it, however
	// writable it happens to be.
	SBOMDirDisabled bool

	// S3 bucket sources (multiple buckets supported)
	S3Buckets []S3BucketConfig

	// API Gateway
	APIPort              int
	MetricsPort          int
	CORSAllowedOrigins   string // Comma-separated allowed origins (default "*" for dev)
	CORSAllowedMethods   string // Comma-separated allowed HTTP methods (default: empty -> route-specific defaults) (#136)
	CORSAllowedHeaders   string // Comma-separated allowed request headers (default: empty -> standard defaults) (#136)
	CORSAllowCredentials bool   // Whether to set Access-Control-Allow-Credentials: true (not with wildcard "*") (#136)
	CORSMaxAge           int    // Preflight cache duration in seconds (default: 86400) (#136)
	RateLimitMax         int    // Requests per IP per 10s window; 0 disables the limiter

	// Worker
	WorkerID          string
	WorkerBatchSize   int
	MaxDocumentSizeMB int // Max accepted document size for worker parsing, in MB (default 50; 0 = unlimited)

	// AdvisorySources are the OSV-format advisory feeds from ADVISORY_SOURCES
	// ("name|index[|purl-prefix…]", comma-separated). The cve-refresher
	// syncs them into advisory_records; the parsing worker and the refresher
	// match SBOM packages against them, feed first for the prefixes a feed
	// is authoritative for. Empty: osv.dev only.
	AdvisorySources []advisory.Source

	// Public exploit-code index (cve-refresher). SkipExploitRefs turns the
	// daily sync off; ExploitFeeds are the enabled sources with the URL of
	// each index (EXPLOIT_SOURCES, EXPLOIT_<SOURCE>_URL).
	SkipExploitRefs bool
	ExploitFeeds    []exploit.Feed

	// CISA KEV catalogue sync (cve-refresher, #410). SkipKEV disables the
	// daily feed sync; KEVFeedURL overrides the default CISA JSON URL (https://
	// or file:// for air-gapped mirrors).
	SkipKEV    bool
	KEVFeedURL string

	// EPSS scores (cve-refresher, #64). SkipEPSS turns the daily download
	// off; EPSSFeedURL is the gzip-compressed CSV (EPSS_FEED_URL, default
	// the newest upstream day; https:// or file://).
	SkipEPSS    bool
	EPSSFeedURL string

	// Feature flags
	SkipOSV                   bool     // Skip OSV vulnerability lookups (fast ingestion, licenses only)
	DedupByImageDigest        bool     // Reuse existing image SBOMs when ?image= is supplied
	SkipGitHubResolve         bool     // Skip GitHub license resolution for unknown licenses
	SkipNPMResolve            bool     // Skip npm registry license resolution for unknown licenses
	SkipNuGetResolve          bool     // Skip NuGet license resolution for unknown licenses
	SkipDepsDevResolve        bool     // Skip deps.dev license resolution for unknown licenses
	SkipPackagistResolve      bool     // Skip Packagist (Composer) license resolution for unknown licenses
	SkipPyPIResolve           bool     // Skip PyPI license resolution for unknown licenses
	SkipClearlyDefinedResolve bool     // Skip ClearlyDefined license resolution and discrepancy check
	PrivatePackagePrefixes    []string // PURL or scope prefixes for internal/private packages (never queried externally)
	SBOMLimit                 int      // Max number of SBOMs to enqueue (0 = unlimited)
	IgnorePrefix              string   // Files with this prefix are skipped during local scan (default "_")
	ExceptionsFile            string   // Path to license-exceptions.json
	// ExceptionsSource replaces ExceptionsFile with a remote document: an
	// https:// URL or an s3://bucket/key URI (the bucket must be in
	// S3_BUCKETS). Empty means ExceptionsFile. ExceptionsSourceToken is sent
	// as a bearer token to an HTTPS source.
	ExceptionsSource      string
	ExceptionsSourceToken string
	// ExceptionsRefreshInterval is how often the exceptions are re-read, so
	// a ConfigMap edit or a new remote version takes effect without a
	// restart. 0 disables polling.
	ExceptionsRefreshInterval   time.Duration
	CryptoPolicyFile            string
	CryptoPolicySource          string
	CryptoPolicySourceToken     string
	CryptoPolicyRefreshInterval string
	CryptoLibrariesFile         string
	// PrivateVulnerabilitiesFile is the path to private-vulnerabilities.json.
	PrivateVulnerabilitiesFile string
	// PrivateVulnerabilitiesSource replaces PrivateVulnerabilitiesFile with
	// a remote document: an https:// URL or an s3://bucket/key URI.
	PrivateVulnerabilitiesSource      string
	PrivateVulnerabilitiesSourceToken string
	// PrivateVulnerabilitiesRefreshInterval is how often the private advisories
	// are re-read. 0 disables polling.
	PrivateVulnerabilitiesRefreshInterval time.Duration
	// ProjectGroupsFile is the optional mapping file that assigns projects
	// to parents explicitly (internal/projectgroup). A missing file means
	// "no explicit rules"; the automatic grouping still applies.
	ProjectGroupsFile     string
	LicensePolicyFile     string // Path to license-policy.json
	RemediationPolicyFile string // Path to remediation-policy.json
	// LicenseExpressionMode overrides the policy file's expressionMode for
	// compound SPDX expressions: "strict" | "permissive-wins" | "off".
	// Empty (default) defers to the policy file, then the built-in default.
	LicenseExpressionMode string
	GitHubToken           string // GitHub personal access token (optional, increases rate limit)

	// Multi-cluster
	ClusterName string // Cluster identifier for this instance (default "" = unassigned)

	// Ownership dimensions orthogonal to cluster (#138 namespace, #57 project).
	// Instance-wide defaults, used when nothing more specific (per-bucket
	// config, path derivation, upload query param) supplies a value.
	Namespace string // Default namespace (default "" = unassigned)
	Project   string // Default project   (default "" = unassigned)
	// Origin (#455) records how the SBOM was produced: cluster-scan, ci,
	// registry, vendor, manual. Instance-wide default, used when nothing more
	// specific supplies a value.
	Origin string // Default origin (default "" = unassigned)
	// Parent is the instance-wide default parent (product) for every
	// ingested SBOM, from PARENT. Rarely useful instance-wide; per-bucket
	// "parent", the "parent" path-layout token and ?parent= on upload are the
	// usual sources. Empty = resolve automatically at query time.
	Parent string

	// Tags (#357) are instance-wide grouping labels applied to every ingested
	// SBOM, from a comma-separated TAGS env var. They group projects along an
	// axis that has nothing to do with where a workload runs, which is what
	// makes them work on catalogue-style instances that have no cluster.
	// Additive, not an override: per-bucket and per-upload tags are merged on
	// top rather than replacing these.
	Tags []string

	// IngestPathLayout opts into deriving cluster/namespace/project from an
	// object's position in the source, e.g. "cluster/namespace/project" for
	// keys like prod-eu/payments/payment-service/sbom.spdx.json. Empty (the
	// default) disables derivation entirely. Validated at Load() time --
	// see internal/ingestpath.
	IngestPathLayout string

	// API Authentication (opt-in, all empty by default)
	AuthEnabled  bool         // Enable auth middleware (default false)
	ServiceToken string       // Shared secret for upstream proxy/gateway integrations
	APIKeys      []string     // Pre-shared API keys for direct API consumers (CI/CD, scripts)
	NamedAPIKeys []apikey.Key // Named, scoped API keys (#456) from API_KEYS_JSON
	BadgesPublic bool         // Opt out /api/v1/badges/* from auth when AUTH_ENABLED=true
	BrandName    string       // Brand label for badges, resolved from ui-config.json or BRAND_NAME

	// Push-model upload (#135)
	MaxUploadSizeMB      int // Max accepted body size for POST /api/v1/sboms/upload, in MB (default 50)
	MaxConcurrentUploads int // Max concurrent uploads allowed (default 10; 0 = unlimited)

	// Transparency Exchange API (TEA Beta 2, #534).
	// Base URL advertised in /.well-known/tea. Empty = auto-detected from request.
	TEABaseURL string

	// Tier-2 fidelity capture (#256): where the original SBOM bytes are kept.
	//   OriginalStoreBackend: "auto" (default) | "s3" | "fs" | "none"
	//     auto → "s3" when any S3 bucket is configured, else "fs" when
	//     OriginalStoreFSPath is set, else "none".
	//   OriginalStoreS3Bucket: bucket to write to; must be one of S3Buckets
	//     (default: first non-skipScan bucket, else first bucket).
	//   OriginalStoreS3Prefix: key prefix inside that bucket
	//     (default "_bomhort/originals/" — skipped by the ingestion watcher).
	//   OriginalStoreFSPath: directory for the fs backend (a PVC shared by
	//     parsing-worker and api-gateway).
	OriginalStoreBackend  string
	OriginalStoreS3Bucket string
	OriginalStoreS3Prefix string
	OriginalStoreFSPath   string

	// OSV evaluation (#547).
	//   OSVMode: "remote" (default) asks api.osv.dev; "local" evaluates
	//     against OSV export snapshots and never falls back to the API.
	//   OSVSnapshotDir: the snapshot directory. Shared by the cve-refresher
	//     and its readers, or, with OSVSnapshotS3Bucket set, each process's
	//     own copy of the snapshot published there.
	//   OSVSnapshotSource: https:// base laid out like osv.dev's bucket, or a
	//     file:// directory of manually provisioned exports.
	//   OSVSnapshotEcosystems: OSV export names; empty derives them from the
	//     stored PURLs, "all" takes the global export.
	//   OSVSnapshotMaxAge: age after which the snapshot is reported stale.
	//   OSVSnapshotMaxDownloadMB / OSVSnapshotMaxUncompressedMB: per-export
	//     size limits of a sync.
	//   OSVSnapshotS3Bucket / OSVSnapshotS3Prefix: S3 store the refresher
	//     publishes snapshots to, for consumers without a shared filesystem.
	//     The bucket must be one of S3Buckets.
	OSVMode                      string
	OSVSnapshotDir               string
	OSVSnapshotSource            string
	OSVSnapshotEcosystems        []string
	OSVSnapshotMaxAge            time.Duration
	OSVSnapshotMaxDownloadMB     int
	OSVSnapshotMaxUncompressedMB int
	OSVSnapshotS3Bucket          string
	OSVSnapshotS3Prefix          string

	// MCP server (#399). The MCP server is a *consumer* of the REST contract,
	// not a second reader of ClickHouse: it holds no database credentials and
	// can therefore only expose what the API already exposes.
	//
	//   MCPTransport:      "stdio" (default) | "http". stdio is the default on
	//                      purpose — an MCP server reachable over the network
	//                      is a remote tool-execution surface, so it has to be
	//                      asked for explicitly.
	//   MCPHTTPAddr:       listen address for the http transport. Defaults to
	//                      loopback, not 0.0.0.0.
	//   MCPHTTPToken:      bearer token clients must present (http only).
	//   MCPAllowedOrigins: explicit Origin allow-list (http only). "*" is
	//                      rejected; see cmd/mcp-server for why.
	//   MCPAPIBaseURL:     base URL of the BOMHort API gateway.
	//   MCPAPIKey /
	//   MCPServiceToken:   credentials sent *to* the API gateway when it runs
	//                      with AUTH_ENABLED. Default to the instance-wide
	//                      SERVICE_TOKEN / first API_KEYS entry, because the
	//                      chart mounts one secret for the whole release.
	//   MCPRequestTimeout: per-upstream-request timeout, in seconds.
	MCPTransport      string
	MCPHTTPAddr       string
	MCPHTTPToken      string
	MCPAllowedOrigins []string
	MCPAPIBaseURL     string
	MCPAPIKey         string
	MCPServiceToken   string
	MCPRequestTimeout int
}

// MCP transport identifiers.
const (
	MCPTransportStdio = "stdio"
	MCPTransportHTTP  = "http"
)

// OSV evaluation modes (#547).
const (
	OSVModeRemote = "remote"
	OSVModeLocal  = "local"
)

// Original-store backend identifiers (mirrors internal/docstore constants so
// config does not import docstore).
const (
	OriginalStoreAuto = "auto"
	OriginalStoreS3   = "s3"
	OriginalStoreFS   = "fs"
	OriginalStoreNone = "none"
)

// Load reads configuration from environment variables with sensible defaults.
func Load() (*Config, error) {
	clickHouseSecure, err := getEnvBoolStrict("CLICKHOUSE_SECURE", false)
	if err != nil {
		return nil, err
	}
	clickHouseSkipVerify, err := getEnvBoolStrict("CLICKHOUSE_SKIP_VERIFY", false)
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		ClickHouseHost:             getEnv("CLICKHOUSE_HOST", "localhost"),
		ClickHousePort:             getEnvInt("CLICKHOUSE_PORT", 9000),
		ClickHouseDatabase:         getEnv("CLICKHOUSE_DATABASE", "bomhort"),
		ClickHouseUser:             getEnv("CLICKHOUSE_USER", "default"),
		ClickHousePassword:         getEnv("CLICKHOUSE_PASSWORD", ""),
		ClickHouseSecure:           clickHouseSecure,
		ClickHouseSkipVerify:       clickHouseSkipVerify,
		ClickHouseCAFile:           getEnv("CLICKHOUSE_CA_FILE", ""),
		ClickHouseCertFile:         getEnv("CLICKHOUSE_CERT_FILE", ""),
		ClickHouseKeyFile:          getEnv("CLICKHOUSE_KEY_FILE", ""),
		SBOMDir:                    getEnv("SBOM_DIR", "./sboms"),
		SBOMDirDisabled:            getEnvBool("SBOM_DIR_DISABLED", false),
		APIPort:                    getEnvInt("API_PORT", 8080),
		MetricsPort:                getEnvInt("METRICS_PORT", 0),
		CORSAllowedOrigins:         getEnv("CORS_ALLOWED_ORIGINS", "*"),
		CORSAllowedMethods:         normalizeCORSMethods(getEnv("CORS_ALLOWED_METHODS", "")),
		CORSAllowedHeaders:         getEnv("CORS_ALLOWED_HEADERS", ""),
		CORSAllowCredentials:       getEnvBool("CORS_ALLOW_CREDENTIALS", false),
		CORSMaxAge:                 parseCORSMaxAge(os.Getenv("CORS_MAX_AGE"), 86400),
		RateLimitMax:               getEnvInt("RATE_LIMIT_MAX", 100),
		WorkerID:                   getEnv("WORKER_ID", ""),
		WorkerBatchSize:            getEnvInt("WORKER_BATCH_SIZE", 10),
		SkipOSV:                    getEnvBool("SKIP_OSV", false),
		DedupByImageDigest:         getEnvBool("DEDUP_BY_IMAGE_DIGEST", false),
		SkipGitHubResolve:          getEnvBool("SKIP_GITHUB_RESOLVE", false),
		SkipNPMResolve:             getEnvBool("SKIP_NPM_RESOLVE", false),
		SkipNuGetResolve:           getEnvBool("SKIP_NUGET_RESOLVE", false),
		SkipDepsDevResolve:         getEnvBool("SKIP_DEPSDEV_RESOLVE", false),
		SkipPackagistResolve:       getEnvBool("SKIP_PACKAGIST_RESOLVE", false),
		SkipPyPIResolve:            getEnvBool("SKIP_PYPI_RESOLVE", false),
		SkipClearlyDefinedResolve:  getEnvBool("SKIP_CLEARLYDEFINED_RESOLVE", false),
		PrivatePackagePrefixes:     parseCSV(getEnv("PRIVATE_PACKAGE_PREFIXES", "")),
		SBOMLimit:                  getEnvInt("SBOM_LIMIT", 0),
		IgnorePrefix:               getEnv("SBOM_IGNORE_PREFIX", "_"),
		ExceptionsFile:             getEnv("EXCEPTIONS_FILE", "/data/config/license-exceptions.json"),
		CryptoPolicyFile:           getEnv("CRYPTO_POLICY_FILE", "/data/config/crypto-policy.json"),
		CryptoLibrariesFile:        getEnv("CRYPTO_LIBRARIES_FILE", ""),
		PrivateVulnerabilitiesFile: getEnv("PRIVATE_VULNERABILITIES_FILE", "/data/config/private-vulnerabilities.json"),
		ProjectGroupsFile:          getEnv("PROJECT_GROUPS_FILE", "/data/config/project-groups.json"),
		LicensePolicyFile:          getEnv("LICENSE_POLICY_FILE", "/data/config/license-policy.json"),
		RemediationPolicyFile:      getEnv("REMEDIATION_POLICY_FILE", "/data/config/remediation-policy.json"),
		LicenseExpressionMode:      strings.ToLower(strings.TrimSpace(getEnv("LICENSE_EXPRESSION_MODE", ""))),
		GitHubToken:                getEnv("GITHUB_TOKEN", ""),
		ClusterName:                getEnv("CLUSTER_NAME", ""),
		Namespace:                  getEnv("NAMESPACE", ""),
		Project:                    getEnv("PROJECT", ""),
		Origin:                     origin.Normalize(getEnv("ORIGIN", "")),
		Parent:                     strings.TrimSpace(getEnv("PARENT", "")),
		Tags:                       tags.Parse(getEnv("TAGS", "")),
		IngestPathLayout:           getEnv("INGEST_PATH_LAYOUT", ""),
		AuthEnabled:                getEnvBool("AUTH_ENABLED", false),
		ServiceToken:               getEnv("SERVICE_TOKEN", ""),
		APIKeys:                    parseAPIKeys(getEnv("API_KEYS", "")),
		BadgesPublic:               getEnvBool("BADGES_PUBLIC", false),
		BrandName:                  getEnv("BRAND_NAME", "BOMHort"),
		MaxUploadSizeMB:            getEnvInt("MAX_UPLOAD_SIZE_MB", 50),
		MaxConcurrentUploads:       getEnvInt("MAX_CONCURRENT_UPLOADS", 10),
		MaxDocumentSizeMB:          boundedMB(getEnvInt("MAX_DOCUMENT_SIZE_MB", 50)),
		TEABaseURL:                 strings.TrimRight(getEnv("TEA_BASE_URL", ""), "/"),

		OriginalStoreBackend:  strings.ToLower(getEnv("ORIGINAL_STORE_BACKEND", OriginalStoreAuto)),
		OriginalStoreS3Bucket: getEnv("ORIGINAL_STORE_S3_BUCKET", ""),
		OriginalStoreS3Prefix: getEnv("ORIGINAL_STORE_S3_PREFIX", "_bomhort/originals/"),
		OriginalStoreFSPath:   getEnv("ORIGINAL_STORE_FS_PATH", ""),

		OSVMode:                      strings.ToLower(strings.TrimSpace(getEnv("OSV_MODE", OSVModeRemote))),
		OSVSnapshotDir:               getEnv("OSV_SNAPSHOT_DIR", "./osv-snapshots"),
		OSVSnapshotSource:            strings.TrimSpace(getEnv("OSV_SNAPSHOT_SOURCE", osvsnapshot.DefaultSource)),
		OSVSnapshotEcosystems:        parseCSV(getEnv("OSV_SNAPSHOT_ECOSYSTEMS", "")),
		OSVSnapshotMaxDownloadMB:     getEnvInt("OSV_SNAPSHOT_MAX_DOWNLOAD_MB", 4096),
		OSVSnapshotMaxUncompressedMB: getEnvInt("OSV_SNAPSHOT_MAX_UNCOMPRESSED_MB", 32768),
		OSVSnapshotS3Bucket:          strings.TrimSpace(getEnv("OSV_SNAPSHOT_S3_BUCKET", "")),
		OSVSnapshotS3Prefix:          getEnv("OSV_SNAPSHOT_S3_PREFIX", "_bomhort/osv-snapshots/"),

		MCPTransport:      strings.ToLower(strings.TrimSpace(getEnv("MCP_TRANSPORT", MCPTransportStdio))),
		MCPHTTPAddr:       getEnv("MCP_HTTP_ADDR", "127.0.0.1:8081"),
		MCPHTTPToken:      getEnv("MCP_HTTP_TOKEN", ""),
		MCPAllowedOrigins: parseCSV(getEnv("MCP_ALLOWED_ORIGINS", "")),
		MCPAPIBaseURL:     getEnv("MCP_API_BASE_URL", "http://localhost:8080"),
		MCPAPIKey:         getEnv("MCP_API_KEY", ""),
		MCPServiceToken:   getEnv("MCP_SERVICE_TOKEN", ""),
		MCPRequestTimeout: getEnvInt("MCP_REQUEST_TIMEOUT_SECONDS", 30),
	}
	if err := cfg.ValidateClickHouseTLS(); err != nil {
		return nil, err
	}

	if cfg.MaxConcurrentUploads < 0 {
		return nil, fmt.Errorf("invalid MAX_CONCURRENT_UPLOADS %d (want a non-negative integer; 0 disables the limit)", cfg.MaxConcurrentUploads)
	}

	if err := loadClickHouseLimits(cfg); err != nil {
		return nil, err
	}
	if cfg.Origin != "" && !origin.IsValid(cfg.Origin) {
		return nil, fmt.Errorf("invalid ORIGIN %q", cfg.Origin)
	}

	cfg.SkipExploitRefs = getEnvBool("SKIP_EXPLOIT_REFS", false)
	feeds, err := loadExploitFeeds()
	if err != nil {
		return nil, err
	}
	cfg.ExploitFeeds = feeds

	cfg.SkipKEV = getEnvBool("SKIP_KEV", false)
	kevURL, err := loadKEVFeedURL()
	if err != nil {
		return nil, err
	}
	cfg.KEVFeedURL = kevURL

	cfg.SkipEPSS = getEnvBool("SKIP_EPSS", false)
	cfg.EPSSFeedURL = strings.TrimSpace(getEnv("EPSS_FEED_URL", epss.DefaultURL))
	if !strings.HasPrefix(cfg.EPSSFeedURL, "https://") && !strings.HasPrefix(cfg.EPSSFeedURL, "file://") {
		// Plain http:// is refused: a feed rewritten in transit would
		// reorder every finding listing sorted by EPSS.
		return nil, fmt.Errorf("invalid EPSS_FEED_URL (want an https:// or file:// URL)")
	}

	switch cfg.MCPTransport {
	case MCPTransportStdio, MCPTransportHTTP:
	default:
		return nil, fmt.Errorf("invalid MCP_TRANSPORT %q (want stdio|http)", cfg.MCPTransport)
	}

	namedKeys, err := apikey.ParseKeysJSON(getEnv("API_KEYS_JSON", ""))
	if err != nil {
		return nil, fmt.Errorf("invalid API_KEYS_JSON: %w", err)
	}
	cfg.NamedAPIKeys = namedKeys

	// Reject duplicate secrets between named API keys and SERVICE_TOKEN / flat API_KEYS (#456).
	// The service-token and flat-key checks run first in auth middleware, so secret reuse
	// would authenticate without a named key context, silently bypassing scope restrictions.
	if cfg.ServiceToken != "" {
		for _, k := range cfg.NamedAPIKeys {
			if k.Secret == cfg.ServiceToken {
				return nil, fmt.Errorf("named API key %q reuses SERVICE_TOKEN secret", k.Name)
			}
		}
		for _, flat := range cfg.APIKeys {
			if flat == cfg.ServiceToken {
				return nil, fmt.Errorf("API_KEYS entry reuses SERVICE_TOKEN secret")
			}
		}
	}
	for _, flat := range cfg.APIKeys {
		for _, k := range cfg.NamedAPIKeys {
			if k.Secret == flat {
				return nil, fmt.Errorf("named API key %q reuses a secret from API_KEYS", k.Name)
			}
		}
	}

	// The release ships one secret for every component, so an operator who set
	// SERVICE_TOKEN/API_KEYS for the gateway should not have to repeat them
	// under a second name just to let the MCP server through its own auth.
	if cfg.MCPServiceToken == "" {
		cfg.MCPServiceToken = cfg.ServiceToken
	}
	if cfg.MCPAPIKey == "" {
		if len(cfg.APIKeys) > 0 {
			cfg.MCPAPIKey = cfg.APIKeys[0]
		} else if len(cfg.NamedAPIKeys) > 0 {
			cfg.MCPAPIKey = cfg.NamedAPIKeys[0].Secret
		}
	}

	switch cfg.OriginalStoreBackend {
	case OriginalStoreAuto, OriginalStoreS3, OriginalStoreFS, OriginalStoreNone:
	default:
		return nil, fmt.Errorf("invalid ORIGINAL_STORE_BACKEND %q (want auto|s3|fs|none)", cfg.OriginalStoreBackend)
	}

	sources, err := advisory.ParseSources(getEnv("ADVISORY_SOURCES", ""))
	if err != nil {
		return nil, fmt.Errorf("invalid ADVISORY_SOURCES: %w", err)
	}
	cfg.AdvisorySources = sources

	cfg.ExceptionsSource = strings.TrimSpace(getEnv("EXCEPTIONS_SOURCE", ""))
	cfg.ExceptionsSourceToken = getEnv("EXCEPTIONS_SOURCE_TOKEN", "")
	interval, err := time.ParseDuration(getEnv("EXCEPTIONS_REFRESH_INTERVAL", "60s"))
	if err != nil || interval < 0 {
		return nil, fmt.Errorf("invalid EXCEPTIONS_REFRESH_INTERVAL %q (want a duration such as 60s, or 0 to disable)", os.Getenv("EXCEPTIONS_REFRESH_INTERVAL"))
	}
	cfg.ExceptionsRefreshInterval = interval

	cfg.CryptoPolicySource = strings.TrimSpace(getEnv("CRYPTO_POLICY_SOURCE", ""))
	cfg.CryptoPolicySourceToken = getEnv("CRYPTO_POLICY_SOURCE_TOKEN", "")
	cfg.CryptoPolicyRefreshInterval = getEnv("CRYPTO_POLICY_REFRESH_INTERVAL", "60s")

	cfg.PrivateVulnerabilitiesSource = strings.TrimSpace(getEnv("PRIVATE_VULNERABILITIES_SOURCE", ""))
	cfg.PrivateVulnerabilitiesSourceToken = getEnv("PRIVATE_VULNERABILITIES_SOURCE_TOKEN", "")
	pvtInterval, err := time.ParseDuration(getEnv("PRIVATE_VULNERABILITIES_REFRESH_INTERVAL", "60s"))
	if err != nil || pvtInterval < 0 {
		return nil, fmt.Errorf("invalid PRIVATE_VULNERABILITIES_REFRESH_INTERVAL %q (want a duration such as 60s, or 0 to disable)", os.Getenv("PRIVATE_VULNERABILITIES_REFRESH_INTERVAL"))
	}
	cfg.PrivateVulnerabilitiesRefreshInterval = pvtInterval

	switch cfg.LicenseExpressionMode {
	case "", "strict", "permissive-wins", "off":
	default:
		return nil, fmt.Errorf("invalid LICENSE_EXPRESSION_MODE %q (want strict|permissive-wins|off)", cfg.LicenseExpressionMode)
	}

	if err := origin.Validate(cfg.Origin); err != nil {
		return nil, fmt.Errorf("invalid ORIGIN: %w", err)
	}

	// Fail fast on a malformed layout rather than ingesting a whole fleet with
	// empty namespace/project columns: the DEFAULT '' makes that mistake
	// invisible, and fixing it afterwards requires a full re-ingest.
	if _, err := ingestpath.ParseLayout(cfg.IngestPathLayout); err != nil {
		return nil, fmt.Errorf("invalid INGEST_PATH_LAYOUT: %w", err)
	}

	if cfg.WorkerID == "" {
		hostname, err := os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("failed to get hostname for worker ID: %w", err)
		}
		cfg.WorkerID = hostname
	}

	// Parse S3 bucket configurations.
	// Option 1: JSON array in S3_BUCKETS env var.
	if bucketsJSON := getEnv("S3_BUCKETS", ""); bucketsJSON != "" {
		var buckets []S3BucketConfig
		if err := json.Unmarshal([]byte(bucketsJSON), &buckets); err != nil {
			return nil, fmt.Errorf("failed to parse S3_BUCKETS JSON: %w", err)
		}
		cfg.S3Buckets = buckets
	}

	// Option 2: Simple single-bucket env vars (merged with JSON buckets).
	if name := getEnv("S3_BUCKET", ""); name != "" {
		cfg.S3Buckets = append(cfg.S3Buckets, S3BucketConfig{
			Name:         name,
			Endpoint:     getEnv("S3_ENDPOINT", ""), // empty = auto-resolve from region
			Region:       getEnv("S3_REGION", "us-east-1"),
			AccessKey:    getEnv("S3_ACCESS_KEY", ""),
			SecretKey:    getEnv("S3_SECRET_KEY", ""),
			Prefix:       getEnv("S3_PREFIX", ""),
			UsePathStyle: getEnvBool("S3_USE_PATH_STYLE", false),
			UseSSL:       boolPtr(getEnvBool("S3_USE_SSL", true)),
		})
	}

	// Apply shared settings to buckets that don't have their own.
	sharedAccessKey := getEnv("S3_ACCESS_KEY", "")
	sharedSecretKey := getEnv("S3_SECRET_KEY", "")
	sharedEndpoint := getEnv("S3_ENDPOINT", "")
	sharedRegion := getEnv("S3_REGION", "us-east-1")
	sharedPathStyle := getEnvBool("S3_USE_PATH_STYLE", false)
	sharedUseSSL := getEnvBool("S3_USE_SSL", true)
	for i := range cfg.S3Buckets {
		cfg.S3Buckets[i].Origin = origin.Normalize(cfg.S3Buckets[i].Origin)
		if cfg.S3Buckets[i].Origin != "" && !origin.IsValid(cfg.S3Buckets[i].Origin) {
			return nil, fmt.Errorf("invalid origin for bucket %q: %q", cfg.S3Buckets[i].Name, cfg.S3Buckets[i].Origin)
		}
		if cfg.S3Buckets[i].AccessKey == "" && sharedAccessKey != "" {
			cfg.S3Buckets[i].AccessKey = sharedAccessKey
		}
		if cfg.S3Buckets[i].SecretKey == "" && sharedSecretKey != "" {
			cfg.S3Buckets[i].SecretKey = sharedSecretKey
		}
		if cfg.S3Buckets[i].Endpoint == "" && sharedEndpoint != "" {
			cfg.S3Buckets[i].Endpoint = sharedEndpoint
		}
		if cfg.S3Buckets[i].Region == "" {
			cfg.S3Buckets[i].Region = sharedRegion
		}
		if !cfg.S3Buckets[i].UsePathStyle && sharedPathStyle {
			cfg.S3Buckets[i].UsePathStyle = true
		}
		if cfg.S3Buckets[i].UseSSL == nil {
			cfg.S3Buckets[i].UseSSL = boolPtr(sharedUseSSL)
		}
	}

	// Deduplicate bucket names.
	cfg.S3Buckets = deduplicateBuckets(cfg.S3Buckets)

	// Per-bucket layouts and origins are validated here for the same fail-fast reason.
	for i := range cfg.S3Buckets {
		if _, err := ingestpath.ParseLayout(cfg.S3Buckets[i].PathLayout); err != nil {
			return nil, fmt.Errorf("invalid pathLayout for bucket %q: %w", cfg.S3Buckets[i].Name, err)
		}
		cfg.S3Buckets[i].Origin = origin.Normalize(cfg.S3Buckets[i].Origin)
		if err := origin.Validate(cfg.S3Buckets[i].Origin); err != nil {
			return nil, fmt.Errorf("invalid origin for bucket %q: %w", cfg.S3Buckets[i].Name, err)
		}
	}

	if err := loadOSV(cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

// loadOSV validates the OSV evaluation settings (#547). A local-mode
// misconfiguration fails at startup rather than at the first sync, when the
// workers would already be deferring every job.
func loadOSV(cfg *Config) error {
	switch cfg.OSVMode {
	case OSVModeRemote, OSVModeLocal:
	default:
		return fmt.Errorf("invalid OSV_MODE %q (want remote|local)", cfg.OSVMode)
	}
	raw := getEnv("OSV_SNAPSHOT_MAX_AGE", "48h")
	maxAge, err := time.ParseDuration(raw)
	if err != nil || maxAge <= 0 {
		return fmt.Errorf("invalid OSV_SNAPSHOT_MAX_AGE %q (want a positive duration such as 48h)", raw)
	}
	cfg.OSVSnapshotMaxAge = maxAge
	if cfg.OSVSnapshotMaxDownloadMB <= 0 || cfg.OSVSnapshotMaxUncompressedMB <= 0 {
		return fmt.Errorf("OSV_SNAPSHOT_MAX_DOWNLOAD_MB and OSV_SNAPSHOT_MAX_UNCOMPRESSED_MB must be positive")
	}
	if cfg.OSVMode != OSVModeLocal {
		return nil
	}
	if strings.TrimSpace(cfg.OSVSnapshotDir) == "" {
		return fmt.Errorf("OSV_MODE=local needs OSV_SNAPSHOT_DIR")
	}
	if !strings.HasPrefix(cfg.OSVSnapshotSource, "https://") && !strings.HasPrefix(cfg.OSVSnapshotSource, "file://") {
		return fmt.Errorf("invalid OSV_SNAPSHOT_SOURCE %q (want https:// or file://)", cfg.OSVSnapshotSource)
	}
	if b := cfg.OSVSnapshotS3Bucket; b != "" {
		found := false
		for _, s := range cfg.S3Buckets {
			found = found || s.Name == b
		}
		if !found {
			return fmt.Errorf("OSV_SNAPSHOT_S3_BUCKET %q is not one of the buckets in S3_BUCKETS", b)
		}
	}
	return nil
}

// LocalOSV reports whether vulnerabilities are evaluated against OSV
// snapshots instead of api.osv.dev.
func (c *Config) LocalOSV() bool { return c.OSVMode == OSVModeLocal }

// ValidateClickHouseTLS rejects TLS options that would otherwise be ignored
// and incomplete mutual-TLS credentials. It is also called by the connection
// builder because some callers construct Config directly instead of using Load.
func (c *Config) ValidateClickHouseTLS() error {
	if !c.ClickHouseSecure {
		if c.ClickHouseSkipVerify || c.ClickHouseCAFile != "" || c.ClickHouseCertFile != "" || c.ClickHouseKeyFile != "" {
			return fmt.Errorf("ClickHouse TLS options require CLICKHOUSE_SECURE=true")
		}
		return nil
	}
	if (c.ClickHouseCertFile == "") != (c.ClickHouseKeyFile == "") {
		return fmt.Errorf("CLICKHOUSE_CERT_FILE and CLICKHOUSE_KEY_FILE must be configured together")
	}
	return nil
}

// IngestLayout returns the parsed instance-wide ingestion path layout.
// Load() already rejects a malformed layout, so the parse cannot fail here;
// a disabled layout is returned rather than propagating a second error to
// every call site.
func (c *Config) IngestLayout() ingestpath.Layout {
	l, err := ingestpath.ParseLayout(c.IngestPathLayout)
	if err != nil {
		return ingestpath.Layout{}
	}
	return l
}

// BucketTags returns the grouping labels for a bucket: the instance-wide
// TAGS merged with the bucket's own.
//
// Merged rather than overridden, unlike namespace/project: tags are a
// many-to-many grouping, so a bucket labelling its contents
// "sandbox-applications" adds to — it does not contradict — an instance-wide
// "cncf" label. Dropping the global one here would make the two levels
// mutually exclusive and force operators to repeat the global tag in every
// bucket.
func (c *Config) BucketTags(b S3BucketConfig) []string {
	return tags.Merge(c.Tags, b.Tags)
}

// BucketIngestLayout returns the layout for a bucket: its own pathLayout
// when set, otherwise the instance-wide one.
func (c *Config) BucketIngestLayout(b S3BucketConfig) ingestpath.Layout {
	if strings.TrimSpace(b.PathLayout) == "" {
		return c.IngestLayout()
	}
	l, err := ingestpath.ParseLayout(b.PathLayout)
	if err != nil {
		return ingestpath.Layout{}
	}
	return l
}

// HasS3Sources returns true if any S3 buckets are configured.
func (c *Config) HasS3Sources() bool {
	return len(c.S3Buckets) > 0
}

// HasLocalSBOMDir reports whether SBOMDir is a directory shared between the
// pods (see SBOMDirDisabled). Check it before treating SBOMDir as storage;
// that the path exists or is writable says nothing about who else can see it.
func (c *Config) HasLocalSBOMDir() bool {
	return !c.SBOMDirDisabled && c.SBOMDir != ""
}

// LocalSBOMPath resolves a job's relative source file to its path under
// SBOMDir. Without a shared directory it fails instead of pointing into the
// pod's own filesystem. It enforces directory containment so a source file
// cannot escape SBOMDir via path traversal ("..") or absolute paths.
func (c *Config) LocalSBOMPath(sourceFile string) (string, error) {
	if !c.HasLocalSBOMDir() {
		return "", fmt.Errorf("%s is a local file, but this instance has no shared SBOM directory (SBOM_DIR_DISABLED)", sourceFile)
	}
	if !filepath.IsLocal(sourceFile) {
		return "", fmt.Errorf("invalid source file path: %q", sourceFile)
	}
	return filepath.Join(c.SBOMDir, sourceFile), nil
}

// ResolvedOriginalStoreBackend resolves "auto" to a concrete backend:
// s3 when any S3 bucket is configured, else fs when a path is set, else none.
func (c *Config) ResolvedOriginalStoreBackend() string {
	if c.OriginalStoreBackend != OriginalStoreAuto {
		return c.OriginalStoreBackend
	}
	switch {
	case c.HasS3Sources():
		return OriginalStoreS3
	case c.OriginalStoreFSPath != "":
		return OriginalStoreFS
	default:
		return OriginalStoreNone
	}
}

// OriginalStoreBucket returns the S3 bucket originals are written to:
// the explicit ORIGINAL_STORE_S3_BUCKET, else the first bucket that is not a
// skipScan (push-upload) bucket, else the first configured bucket. Returns ""
// when no S3 bucket is configured.
func (c *Config) OriginalStoreBucket() string {
	if c.OriginalStoreS3Bucket != "" {
		return c.OriginalStoreS3Bucket
	}
	for _, b := range c.S3Buckets {
		if !b.SkipScan {
			return b.Name
		}
	}
	if len(c.S3Buckets) > 0 {
		return c.S3Buckets[0].Name
	}
	return ""
}

// ClickHouseDSN returns the ClickHouse connection string.
func (c *Config) ClickHouseDSN() string {
	secureParam := ""
	if c.ClickHouseSecure {
		secureParam = "?secure=true"
		if c.ClickHouseSkipVerify {
			secureParam += "&skip_verify=true"
		}
	}
	return fmt.Sprintf("clickhouse://%s:%s@%s:%d/%s%s",
		c.ClickHouseUser, c.ClickHousePassword,
		c.ClickHouseHost, c.ClickHousePort, c.ClickHouseDatabase, secureParam)
}

// deduplicateBuckets removes duplicate bucket entries by name.
// Later entries override earlier ones.
func deduplicateBuckets(buckets []S3BucketConfig) []S3BucketConfig {
	seen := make(map[string]int, len(buckets))
	var result []S3BucketConfig
	for _, b := range buckets {
		key := b.Name + "|" + b.Prefix
		if idx, ok := seen[key]; ok {
			result[idx] = b // override
		} else {
			seen[key] = len(result)
			result = append(result, b)
		}
	}
	return result
}

func getEnv(key, fallback string) string {
	if val, ok := os.LookupEnv(key); ok && val != "" {
		return val
	}
	return fallback
}

// boundedMB maps an unusable size limit to the 50 MB default: a negative value
// would silently mean "unlimited" downstream, and a huge one overflows the
// MB-to-bytes multiplication. 0 stays "unlimited" on purpose.
func boundedMB(mb int) int {
	if mb < 0 || mb > 1<<20 {
		return 50
	}
	return mb
}

func getEnvInt(key string, fallback int) int {
	val, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	i, err := strconv.Atoi(val)
	if err != nil {
		return fallback
	}
	return i
}

// parseCORSMaxAge parses CORS_MAX_AGE, defaulting to 86400.
// Per W3C CORS, 0 disables preflight caching and must be honored.
// Negative or non-numeric values are logged as warnings and fall back to 86400.
func parseCORSMaxAge(val string, fallback int) int {
	if val == "" {
		return fallback
	}
	i, err := strconv.Atoi(val)
	if err != nil {
		log.Printf("WARNING: invalid CORS_MAX_AGE %q, falling back to %d", val, fallback)
		return fallback
	}
	if i < 0 {
		log.Printf("WARNING: negative CORS_MAX_AGE %d is not allowed, falling back to %d", i, fallback)
		return fallback
	}
	return i
}

// normalizeCORSMethods normalizes a comma-separated list of HTTP methods to uppercase.
func normalizeCORSMethods(methods string) string {
	if methods == "" {
		return ""
	}
	parts := strings.Split(methods, ",")
	norm := make([]string, 0, len(parts))
	for _, p := range parts {
		m := strings.ToUpper(strings.TrimSpace(p))
		if m != "" {
			norm = append(norm, m)
		}
	}
	return strings.Join(norm, ", ")
}

// loadClickHouseLimits reads the per-query limits. Unlike getEnvInt it
// refuses malformed or negative values: silently falling back to "no limit"
// would leave an operator believing a guard is in place that is not.
func loadClickHouseLimits(cfg *Config) error {
	execTime, err := getEnvNonNegative("CLICKHOUSE_MAX_EXECUTION_TIME", math.MaxInt32)
	if err != nil {
		return err
	}
	memory, err := getEnvNonNegative("CLICKHOUSE_MAX_MEMORY_USAGE", math.MaxInt64)
	if err != nil {
		return err
	}
	threads, err := getEnvNonNegative("CLICKHOUSE_MAX_THREADS", math.MaxInt32)
	if err != nil {
		return err
	}
	cfg.ClickHouseMaxExecutionTime = int(execTime)
	cfg.ClickHouseMaxMemoryUsage = memory
	cfg.ClickHouseMaxThreads = int(threads)
	return nil
}

func getEnvNonNegative(key string, max int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 || v > max {
		return 0, fmt.Errorf("invalid %s %q (want a non-negative integer, 0 = unset)", key, raw)
	}
	return v, nil
}

func getEnvBool(key string, fallback bool) bool {
	val, ok := os.LookupEnv(key)
	if !ok || val == "" {
		return fallback
	}
	return val == "1" || val == "true" || val == "yes"
}

func getEnvBoolStrict(key string, fallback bool) (bool, error) {
	val, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(strings.TrimSpace(val))
	if err != nil {
		return false, fmt.Errorf("invalid %s %q (want a boolean such as true or false)", key, val)
	}
	return parsed, nil
}

func boolPtr(v bool) *bool { return &v }

// parseAPIKeys splits a comma-separated list of API keys, trimming whitespace
// and filtering out empty entries.
func parseAPIKeys(raw string) []string { return parseCSV(raw) }

// parseCSV splits a comma-separated env var into non-empty, trimmed entries.
// Returns nil (not an empty slice) when nothing is left, so callers can test
// for "unset" with len() == 0 regardless of whether the variable was absent or
// contained only separators.
func parseCSV(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	keys := make([]string, 0, len(parts))
	for _, p := range parts {
		k := strings.TrimSpace(p)
		if k != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	return keys
}

// S3BucketNames returns a comma-separated list of configured bucket names (for logging).
func (c *Config) S3BucketNames() string {
	names := make([]string, len(c.S3Buckets))
	for i, b := range c.S3Buckets {
		if b.Prefix != "" {
			names[i] = b.Name + "/" + b.Prefix
		} else {
			names[i] = b.Name
		}
	}
	return strings.Join(names, ", ")
}

// loadExploitFeeds reads EXPLOIT_SOURCES (comma-separated, default all
// three) and the per-source index URL EXPLOIT_<SOURCE>_URL (default the
// upstream file; file:// for an air-gapped mirror). An unknown source name
// or URL scheme is refused rather than silently skipped, and so is plain
// http://: an index rewritten in transit would plant false exploit matches.
func loadExploitFeeds() ([]exploit.Feed, error) {
	names := exploit.Sources
	if raw, ok := os.LookupEnv("EXPLOIT_SOURCES"); ok && strings.TrimSpace(raw) != "" {
		names = nil
		seen := map[string]bool{}
		for _, n := range parseCSV(strings.ToLower(raw)) {
			if !exploit.IsSource(n) {
				return nil, fmt.Errorf("invalid EXPLOIT_SOURCES entry %q (want %s)", n, strings.Join(exploit.Sources, ", "))
			}
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	feeds := make([]exploit.Feed, 0, len(names))
	for _, n := range names {
		key := "EXPLOIT_" + strings.ToUpper(n) + "_URL"
		u := strings.TrimSpace(getEnv(key, exploit.DefaultURLs[n]))
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "file://") {
			return nil, fmt.Errorf("invalid %s (want an https:// or file:// URL)", key)
		}
		feeds = append(feeds, exploit.Feed{Source: n, URL: u})
	}
	return feeds, nil
}

func loadKEVFeedURL() (string, error) {
	u := strings.TrimSpace(getEnv("KEV_FEED_URL", kev.DefaultFeedURL))
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "file://") {
		return "", fmt.Errorf("invalid KEV_FEED_URL (want an https:// or file:// URL)")
	}
	return u, nil
}

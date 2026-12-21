package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/apikey"
	"github.com/seebom-labs/bomhort/backend/internal/claimlock"
	"github.com/seebom-labs/bomhort/backend/internal/clearlydefined"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
	"github.com/seebom-labs/bomhort/backend/internal/docstore"
	"github.com/seebom-labs/bomhort/backend/internal/evidence"
	"github.com/seebom-labs/bomhort/backend/internal/imageid"
	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/internal/metrics"
	originpkg "github.com/seebom-labs/bomhort/backend/internal/origin"
	"github.com/seebom-labs/bomhort/backend/internal/repo"
	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
	s3client "github.com/seebom-labs/bomhort/backend/internal/s3"
	"github.com/seebom-labs/bomhort/backend/internal/sanitize"
	"github.com/seebom-labs/bomhort/backend/internal/sourcerepo"
	tagpkg "github.com/seebom-labs/bomhort/backend/internal/tags"
	"github.com/seebom-labs/bomhort/backend/internal/tea"
	"github.com/seebom-labs/bomhort/backend/internal/vex"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// uploadPath is the push-model SBOM/VEX upload route (#135). Defined once so
// the mux registration and the CORS per-route method scoping can't drift.
const uploadPath = "/api/v1/sboms/upload"

// uploadCleanupTimeout bounds the best-effort S3 RemoveObject issued when an
// upload was already staged but its ingestion-job enqueue failed. Runs on a
// fresh context (the request's may be cancelled), so it needs its own deadline.
const uploadCleanupTimeout = 10 * time.Second

// uuidPattern validates UUID path parameters to prevent injection.
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// vulnIDPattern validates vulnerability IDs (e.g., CVE-2024-12345, GHSA-xxxx-xxxx-xxxx).
var vulnIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

func parseCryptoPolicyRefreshInterval(value string) (time.Duration, error) {
	interval, err := time.ParseDuration(value)
	if err != nil || interval < 0 {
		return 0, fmt.Errorf("invalid CRYPTO_POLICY_REFRESH_INTERVAL %q (want a duration such as 60s, or 0s to disable)", value)
	}
	return interval, nil
}

func main() {
	log.Println("BOMHort API Gateway starting...")

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	cryptoPolicyRefreshInterval, err := parseCryptoPolicyRefreshInterval(cfg.CryptoPolicyRefreshInterval)
	if err != nil {
		log.Fatal(err)
	}

	// Warn if CORS credentials are enabled alongside wildcard origins,
	// because browsers disallow credentials with wildcard origins.
	if cfg.CORSAllowCredentials {
		hasWildcard := false
		for _, o := range strings.Split(cfg.CORSAllowedOrigins, ",") {
			if strings.TrimSpace(o) == "*" {
				hasWildcard = true
				break
			}
		}
		if hasWildcard {
			log.Printf("WARNING: CORS_ALLOW_CREDENTIALS=true is configured with wildcard origin %q. Browsers reject credentialed requests with wildcard origins; configure explicit origins in CORS_ALLOWED_ORIGINS.", cfg.CORSAllowedOrigins)
		}
	}

	chClient, err := clickhouse.NewClient(cfg)
	if err != nil {
		log.Fatalf("Failed to connect to ClickHouse: %v", err)
	}
	defer chClient.Close()

	var imageDedupLock claimlock.KeyedLocker
	if cfg.DedupByImageDigest {
		imageDedupLock, err = claimlock.NewShardedNamed(cfg.WorkerID, "bomhort-image-dedup", 30*time.Second)
		if err != nil {
			log.Fatalf("Failed to initialize image deduplication lock: %v", err)
		}
	}

	// Initialize S3 client for SBOM download (if S3 sources are configured).
	var s3c *s3client.Client
	if cfg.HasS3Sources() {
		bucketConfigs := make([]s3client.BucketConfig, len(cfg.S3Buckets))
		for i, b := range cfg.S3Buckets {
			bucketConfigs[i] = s3client.BucketConfig{
				Name:         b.Name,
				Endpoint:     b.Endpoint,
				Region:       b.Region,
				AccessKey:    b.AccessKey,
				SecretKey:    b.SecretKey,
				Prefix:       b.Prefix,
				UsePathStyle: b.UsePathStyle,
				UseSSL:       b.UseSSL,
				SkipScan:     b.SkipScan,
			}
		}
		s3c, err = s3client.NewClient(bucketConfigs)
		if err != nil {
			log.Printf("WARNING: Failed to create S3 client for downloads: %v", err)
		} else {
			log.Printf("S3 client initialized for downloads (%d bucket(s))", len(cfg.S3Buckets))
		}
	}

	// Tier-2 originals (#256): the download endpoint prefers the byte-exact
	// original captured at ingest over re-reading the (possibly changed or
	// deleted) source file. A misconfigured store is only a warning here —
	// the gateway can still serve from the source path.
	originals, err := docstore.FromConfig(cfg, s3c)
	if err != nil {
		log.Printf("WARNING: original document store unavailable for downloads: %v", err)
		originals = nil
	}

	// Push-model upload storage (#135): either a dedicated skipScan S3 bucket,
	// or a writable local SBOM_DIR as a fallback. Resolved once at startup —
	// uploadHandler uses this instead of re-probing on every request.
	pushBucket, hasPushBucket, localUploadWritable := resolveUploadStorage(cfg, s3c != nil)
	var uploadS3Store uploadObjectStore
	if hasPushBucket {
		uploadS3Store = s3c
	}
	switch {
	case hasPushBucket:
		log.Printf("Push-model upload storage: S3 bucket %q (skipScan)", pushBucket.Name)
	case localUploadWritable:
		log.Printf("Push-model upload storage: local filesystem (%s/pushed)", cfg.SBOMDir)
	case !cfg.HasLocalSBOMDir():
		log.Printf("WARNING: no upload storage available — POST %s will return 503 until S3_BUCKETS has a skipScan bucket (SBOM_DIR_DISABLED: there is no shared SBOM directory to fall back to)", uploadPath)
	default:
		log.Printf("WARNING: no upload storage available — POST %s will return 503 until either S3_BUCKETS has a skipScan bucket or SBOM_DIR (%s) is writable", uploadPath, cfg.SBOMDir)
	}

	var rulesourceS3 rulesource.ObjectGetter
	if s3c != nil {
		rulesourceS3 = s3c
	}
	exceptions, err := watchExceptions(context.Background(), rulesource.Options{
		Source: cfg.ExceptionsSource,
		Paths:  []string{cfg.ExceptionsFile, cfg.SBOMDir + "/license-exceptions.json"},
		Token:  cfg.ExceptionsSourceToken,
		S3:     rulesourceS3,
	}, cfg.ExceptionsRefreshInterval)
	if err != nil {
		log.Fatalf("Invalid license exceptions source: %v", err)
	}

	cryptoPolicy, err := watchCryptoPolicy(context.Background(), rulesource.Options{
		Source: cfg.CryptoPolicySource,
		Paths:  []string{cfg.CryptoPolicyFile},
		Token:  cfg.CryptoPolicySourceToken,
		S3:     rulesourceS3,
	}, cryptoPolicyRefreshInterval)
	if err != nil {
		log.Fatalf("Invalid crypto policy source: %v", err)
	}
	cryptoLibraries, err := loadCryptoLibraries(context.Background(), cfg.CryptoLibrariesFile)
	if err != nil {
		log.Fatalf("Invalid crypto library catalogue: %v", err)
	}

	privateVulns, err := watchPrivateVulnerabilities(context.Background(), rulesource.Options{
		Source: cfg.PrivateVulnerabilitiesSource,
		Paths:  []string{cfg.PrivateVulnerabilitiesFile, cfg.SBOMDir + "/private-vulnerabilities.json"},
		Token:  cfg.PrivateVulnerabilitiesSourceToken,
		S3:     rulesourceS3,
	}, cfg.PrivateVulnerabilitiesRefreshInterval)
	if err != nil {
		log.Fatalf("Invalid private vulnerabilities source: %v", err)
	}

	// Load license policy (permissive/copyleft classification).
	if perm, copy, err := license.LoadPolicy(cfg.LicensePolicyFile); err == nil {
		log.Printf("Loaded license policy: %d permissive, %d copyleft", perm, copy)
	} else {
		log.Printf("Using default license policy: %v", err)
	}
	applyLicenseExpressionMode(cfg.LicenseExpressionMode)

	// Load remediation SLA policy (#411). A missing file keeps the default
	// policy; an existing file that fails to parse or validate stops startup.
	rp, fromFile, err := initRemediationPolicy(cfg.RemediationPolicyFile)
	if err != nil {
		log.Fatalf("Failed to load remediation policy %s: %v", cfg.RemediationPolicyFile, err)
	}
	if fromFile {
		log.Printf("Loaded remediation policy: critical=%dd high=%dd medium=%dd low=%dd",
			rp.SLADays.Critical, rp.SLADays.High, rp.SLADays.Medium, rp.SLADays.Low)
	} else {
		log.Printf("Using default remediation policy (file not found: %s)", cfg.RemediationPolicyFile)
	}

	var cdResolver *clearlydefined.Resolver
	if !cfg.SkipClearlyDefinedResolve {
		cdResolver = clearlydefined.NewResolver()
		cdResolver.SetPrivatePrefixes(cfg.PrivatePackagePrefixes)
	}

	srvCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	m := metrics.New()
	chClient.SetMetrics(m)
	if cfg.MetricsPort > 0 {
		metricsAddr := ":" + strconv.Itoa(cfg.MetricsPort)
		log.Printf("Metrics server listening on %s", metricsAddr)
		go func() {
			if err := m.ListenAndServe(srvCtx, metricsAddr); err != nil {
				log.Printf("Metrics server failed: %v", err)
			}
		}()
	}

	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())

	// Health check (legacy/general).
	mux.HandleFunc("GET /healthz", livezHandler())
	// Liveness probe: process is up. Must NOT depend on external systems so a
	// transient DB outage does not cause K8s to kill otherwise-healthy pods.
	mux.HandleFunc("GET /livez", livezHandler())
	// Readiness probe: pod is ready only when ClickHouse is reachable. Returns
	// 503 otherwise so K8s removes the pod from Service endpoints.
	mux.HandleFunc("GET /readyz", readyzHandler(chClient))

	// Parent grouping (internal/projectgroup): resolved over all projects at
	// query time, cached briefly, re-read when the mapping file changes.
	parents := newParentResolver(chClient.QueryProjectSignals, cfg.ProjectGroupsFile)
	vulnFilter := newVulnFilter(parents.Assignments)

	// Dashboard stats.
	// The ownership filters of /vulnerabilities (#459) scope every count.
	mux.HandleFunc("GET /api/v1/stats/dashboard", func(w http.ResponseWriter, r *http.Request) {
		f, status, msg := vulnFilter(r)
		if status != 0 {
			writeError(w, status, msg)
			return
		}
		stats, err := chClient.QueryDashboardStats(r.Context(), f)
		if err != nil {
			logRequestError(r, "ERROR: dashboard stats", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch dashboard stats")
			return
		}
		writeJSON(w, http.StatusOK, stats)
	})

	// List SBOMs with pagination and optional search / project filter (#398).
	// ?project= is the exact project name as the project listing shows it;
	// ?search= is a substring match on document name or source path. They
	// compose, so a project page can offer a search box within the project.
	// ?min_quality= filters for SBOMs with quality_score >= min_quality (0-100, #537).
	// ?cluster= filters by cluster (#459).
	// ?workload_kind=, ?workload_name= and ?workload_uid= (#458) filter by runtime workload identity.
	mux.HandleFunc("GET /api/v1/sboms", func(w http.ResponseWriter, r *http.Request) {
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		search := sanitizeSearchTerm(r.URL.Query().Get("search"))
		project := sanitizeProjectName(r.URL.Query().Get("project"))
		cluster := strings.TrimSpace(r.URL.Query().Get("cluster"))
		minQuality := parseUint8(r.URL.Query().Get("min_quality"), 0)
		originVal, ok := parseOrigin(r.URL.Query().Get("origin"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid origin (expected cluster-scan, ci, registry, vendor, manual)")
			return
		}
		rawKind := strings.TrimSpace(r.URL.Query().Get("workload_kind"))
		workloadKind := canonicalWorkloadKind(rawKind)
		if rawKind != "" && workloadKind == "" {
			writeError(w, http.StatusBadRequest, "Invalid workload kind")
			return
		}
		workloadName := strings.TrimSpace(r.URL.Query().Get("workload_name"))
		workloadUID := strings.TrimSpace(r.URL.Query().Get("workload_uid"))
		if workloadUID != "" && !isValidUUID(workloadUID) {
			writeError(w, http.StatusBadRequest, "Invalid workload UID")
			return
		}
		digest := strings.TrimSpace(r.URL.Query().Get("digest"))
		imagePrefix := strings.TrimSpace(r.URL.Query().Get("image"))
		if digest != "" && !imageid.ValidDigest(digest) {
			writeError(w, http.StatusBadRequest, "?digest= must be sha256:<64 lowercase hex characters>")
			return
		}
		if imagePrefix != "" && !imageid.ValidRefPrefix(imagePrefix) {
			writeError(w, http.StatusBadRequest, "?image= must be a non-empty image reference prefix of at most 1024 characters")
			return
		}

		resp, err := chClient.QuerySBOMsByImage(r.Context(), page, pageSize, search, project, cluster, originVal, workloadKind, workloadName, workloadUID, minQuality, digest, imagePrefix)
		if err != nil {
			logRequestErrorf(r, "ERROR: list sboms: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch SBOMs")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("GET /api/v1/images", func(w http.ResponseWriter, r *http.Request) {
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		resp, err := chClient.QueryImages(r.Context(), page, pageSize)
		if err != nil {
			logRequestErrorf(r, "ERROR: list images: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch images")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	imageDetail := func(w http.ResponseWriter, r *http.Request, includeBody bool) {
		digest := r.PathValue("digest")
		if !imageid.ValidDigest(digest) {
			writeError(w, http.StatusBadRequest, "digest must be sha256:<64 lowercase hex characters>")
			return
		}
		if !includeBody {
			exists, err := chClient.ImageExists(r.Context(), digest)
			if err != nil {
				logRequestErrorf(r, "ERROR: image existence: %v", err)
				writeError(w, http.StatusInternalServerError, "Failed to check image")
				return
			}
			if !exists {
				writeError(w, http.StatusNotFound, "Image not found")
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		detail, err := chClient.QueryImage(r.Context(), digest, page, pageSize)
		if errors.Is(err, clickhouse.ErrImageNotFound) {
			writeError(w, http.StatusNotFound, "Image not found")
			return
		}
		if err != nil {
			logRequestErrorf(r, "ERROR: image detail: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch image")
			return
		}
		writeJSON(w, http.StatusOK, detail)
	}
	mux.HandleFunc("GET /api/v1/images/{digest}", func(w http.ResponseWriter, r *http.Request) {
		imageDetail(w, r, true)
	})
	mux.HandleFunc("HEAD /api/v1/images/{digest}", func(w http.ResponseWriter, r *http.Request) {
		imageDetail(w, r, false)
	})

	// List vulnerabilities with pagination. Every finding is returned with its
	// VEX status attached; there is no "effective only" filter (a suppressed
	// finding is still worth seeing, and hiding it desynced this list from the
	// dashboard KPI). A legacy vex_filter query parameter is ignored.
	//
	// ?scope=direct|transitive|root|unknown keeps only findings whose package
	// is pulled in that way (migration 025).
	//
	// ?cluster=, ?namespace=, ?project=, ?parent=, ?tag= and ?origin= narrow it to an
	// ownership/origin slice (#459, #455), see vuln_filter.go.
	mux.HandleFunc("GET /api/v1/vulnerabilities", vulnListHandler(chClient, vulnFilter, nil))

	// CSV export of the same listing (#266); streamed, see report_csv.go.
	mux.HandleFunc("GET /api/v1/reports/vulnerabilities", vulnerabilityReportHandler(
		vulnFilter,
		func(ctx context.Context, scope string, f clickhouse.VulnFilter) (vulnerabilityRows, error) {
			cur, err := chClient.StreamVulnerabilities(ctx, scope, f)
			if err != nil {
				return nil, err
			}
			return cur, nil
		},
		time.Now,
	))

	// License compliance overview.
	// ?license=<id> returns that one license with its affected_sboms; the
	// unfiltered list omits them (#447).
	mux.HandleFunc("GET /api/v1/licenses/compliance", func(w http.ResponseWriter, r *http.Request) {
		items, err := chClient.QueryLicenseCompliance(r.Context(), r.URL.Query().Get("license"))
		if err != nil {
			logRequestErrorf(r, "ERROR: license compliance: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch license compliance")
			return
		}
		writeJSON(w, http.StatusOK, items)
	})

	// Where package licenses came from, or why they are missing (migration 024).
	mux.HandleFunc("GET /api/v1/licenses/sources", func(w http.ResponseWriter, r *http.Request) {
		items, err := chClient.QueryLicenseSources(r.Context())
		if err != nil {
			logRequestErrorf(r, "ERROR: license sources: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch license sources")
			return
		}
		writeJSON(w, http.StatusOK, items)
	})

	// License discrepancies where discovered license disagrees with declared (#530).
	mux.HandleFunc("GET /api/v1/licenses/discrepancies", func(w http.ResponseWriter, r *http.Request) {
		sbomID := r.URL.Query().Get("sbom_id")
		if sbomID != "" && !isValidUUID(sbomID) {
			writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
			return
		}
		project := r.URL.Query().Get("project")
		cluster := r.URL.Query().Get("cluster")
		namespace := r.URL.Query().Get("namespace")
		search := sanitizeSearchTerm(r.URL.Query().Get("search"))
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))

		resp, err := chClient.QueryLicenseDiscrepancies(r.Context(), sbomID, project, cluster, namespace, search, page, pageSize)
		if err != nil {
			log.Printf("ERROR: license discrepancies: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch license discrepancies")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("GET /api/v1/sboms/{id}/crypto", cryptoDocumentHandler(chClient))
	mux.HandleFunc("GET /api/v1/projects/{name}/crypto", cryptoProjectHandler(chClient))
	mux.HandleFunc("GET /api/v1/projects/{name}/crypto/history", cryptoHistoryHandler(chClient))
	mux.HandleFunc("GET /api/v1/crypto/inventory", cryptoInventoryHandler(chClient))
	mux.HandleFunc("GET /api/v1/crypto/summary", cryptoSummaryHandler(chClient))
	mux.HandleFunc("GET /api/v1/crypto/agility", cryptoAgilityHandler(chClient))
	mux.HandleFunc("GET /api/v1/crypto/certificates", cryptoCertificatesHandler(chClient))
	mux.HandleFunc("GET /api/v1/crypto/coverage", cryptoCoverageHandler(chClient))
	mux.HandleFunc("GET /api/v1/crypto/policy", cryptoPolicyHandler(chClient, cryptoPolicy))
	mux.HandleFunc("GET /api/v1/crypto/libraries", cryptoLibrariesHandler(chClient, cryptoLibraries))
	mux.HandleFunc("GET /api/v1/crypto/libraries/summary", cryptoLibrarySummaryHandler(chClient, cryptoLibraries))
	registerCryptoMigrationReportRoute(mux,
		func(ctx context.Context, filters clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error) {
			return chClient.StreamCryptoInventoryFiltered(ctx, filters)
		})
	registerCryptoPolicyReportRoute(mux,
		func(ctx context.Context, filters clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error) {
			return chClient.StreamCryptoInventoryFiltered(ctx, filters)
		}, cryptoPolicy)
	mux.HandleFunc("GET /api/v1/reports/crypto-inventory", cryptoReportHandler(
		func(ctx context.Context, filters clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error) {
			return chClient.StreamCryptoInventoryFiltered(ctx, filters)
		}))

	// SBOM dependency tree.
	mux.HandleFunc("GET /api/v1/sboms/{id}/dependencies", func(w http.ResponseWriter, r *http.Request) {
		sbomID := r.PathValue("id")
		if !isValidUUID(sbomID) {
			writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
			return
		}

		nodes, err := chClient.QuerySBOMDependencies(r.Context(), sbomID)
		if err != nil {
			if errors.Is(err, clickhouse.ErrSBOMNotFound) {
				writeError(w, http.StatusNotFound, "SBOM not found")
				return
			}
			logRequestErrorf(r, "ERROR: sbom dependencies for %s: %v", sanitizeLogParam(sbomID), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch dependencies")
			return
		}
		writeJSON(w, http.StatusOK, nodes)
	})

	// SBOM detail with severity breakdown.
	mux.HandleFunc("GET /api/v1/sboms/{id}/detail", func(w http.ResponseWriter, r *http.Request) {
		sbomID := r.PathValue("id")
		if !isValidUUID(sbomID) {
			writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
			return
		}
		detail, err := chClient.QuerySBOMDetail(r.Context(), sbomID)
		if err != nil {
			// A well-formed id that simply does not exist is a 404, not a
			// server fault. Logging it as ERROR buried real failures in noise
			// that any crawler or stale bookmark could generate at will.
			if errors.Is(err, clickhouse.ErrSBOMNotFound) {
				writeError(w, http.StatusNotFound, "SBOM not found")
				return
			}
			logRequestErrorf(r, "ERROR: sbom detail for %s: %v", sanitizeLogParam(sbomID), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch SBOM detail")
			return
		}
		writeJSON(w, http.StatusOK, detail)
	})

	// Vulnerabilities for a specific SBOM.
	mux.HandleFunc("GET /api/v1/sboms/{id}/vulnerabilities", sbomVulnerabilitiesHandler(chClient))

	// Reachability evidence ingest for a specific SBOM (#535).
	mux.HandleFunc("POST /api/v1/sboms/{id}/evidence", evidenceHandler(cfg, chClient))

	// VEX statements scoped to one SBOM (#350). ?format=openvex returns the
	// effective decisions as one OpenVEX document instead (#533); without it
	// the route keeps returning the JSON statement listing.
	mux.HandleFunc("GET /api/v1/sboms/{id}/vex", func(w http.ResponseWriter, r *http.Request) {
		sbomID := r.PathValue("id")
		if _, err := uuid.Parse(sbomID); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
			return
		}
		switch r.URL.Query().Get("format") {
		case "":
		case vexFormatOpenVEX:
			serveOpenVEX(w, r, "sbom-"+sbomID, "SBOM not found", func() (*clickhouse.VEXExport, bool, error) {
				return chClient.QuerySBOMVEXExport(r.Context(), sbomID)
			})
			return
		default:
			writeError(w, http.StatusBadRequest, "format must be openvex")
			return
		}
		stmts, err := chClient.QuerySBOMVEXStatements(r.Context(), sbomID)
		if err != nil {
			logRequestErrorf(r, "ERROR: sbom vex statements for %s: %v", sanitizeLogParam(sbomID), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch VEX statements")
			return
		}
		writeJSON(w, http.StatusOK, stmts)
	})

	mux.HandleFunc("GET /api/v1/sboms/{id}/licenses", func(w http.ResponseWriter, r *http.Request) {
		sbomID := r.PathValue("id")
		if !isValidUUID(sbomID) {
			writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
			return
		}
		licenses, err := chClient.QuerySBOMLicenses(r.Context(), sbomID)
		if err != nil {
			logRequestErrorf(r, "ERROR: sbom licenses for %s: %v", sanitizeLogParam(sbomID), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch SBOM licenses")
			return
		}
		writeJSON(w, http.StatusOK, licenses)
	})

	// Attribution NOTICE export for an SBOM (#530).
	mux.HandleFunc("GET /api/v1/sboms/{id}/notices", func(w http.ResponseWriter, r *http.Request) {
		sbomID := r.PathValue("id")
		if !isValidUUID(sbomID) {
			writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
			return
		}
		targetName, pkgs, err := chClient.QuerySBOMPackagesForNotice(r.Context(), sbomID)
		if errors.Is(err, clickhouse.ErrSBOMNotFound) {
			writeError(w, http.StatusNotFound, "SBOM not found")
			return
		}
		if err != nil {
			log.Printf("ERROR: sbom packages for notice %s: %v", sanitizeLogParam(sbomID), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch packages for notice")
			return
		}

		content := cdResolver.GenerateNoticeWithFallback(r.Context(), targetName, pkgs)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, noticeFilename(targetName)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(content))
	})

	// Projects with non-compliant licenses (filtered by exceptions).
	// ?summary=true replaces the package lists with counts: the full listing
	// carries every non-compliant package name and grows with the instance.
	mux.HandleFunc("GET /api/v1/projects/license-compliance", func(w http.ResponseWriter, r *http.Request) {
		excIdx, ok := requestExceptions(w, exceptions)
		if !ok {
			return
		}
		if r.URL.Query().Get("summary") == "true" {
			summaries, err := chClient.QueryProjectLicenseViolationSummaries(r.Context(), excIdx, r.URL.Query().Get("search"))
			if err != nil {
				logRequestErrorf(r, "ERROR: license violation summaries: %v", err)
				writeError(w, http.StatusInternalServerError, "Failed to fetch license violations")
				return
			}
			writeJSON(w, http.StatusOK, summaries)
			return
		}
		violations, err := chClient.QueryProjectsWithLicenseViolations(r.Context(), excIdx)
		if err != nil {
			logRequestErrorf(r, "ERROR: license violations: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch license violations")
			return
		}
		writeJSON(w, http.StatusOK, violations)
	})

	// Project list view – groups SBOMs by project with aggregated stats.
	// ?group_by=parent returns parents with their member projects instead
	// (dto.ProjectGroupItem), paged by group.
	mux.HandleFunc("GET /api/v1/projects", func(w http.ResponseWriter, r *http.Request) {
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		search := sanitizeSearchTerm(r.URL.Query().Get("search"))
		// ?tag= narrows the listing to one grouping. Normalised through the
		// same path as ingestion so a filter typed "Sandbox-Applications"
		// still matches data stored as "sandbox-applications"; without that
		// the filter would silently return nothing.
		tag := firstTag(tagpkg.Parse(r.URL.Query().Get("tag")))

		groupBy := strings.TrimSpace(r.URL.Query().Get("group_by"))
		if groupBy != "" && groupBy != "parent" {
			writeError(w, http.StatusBadRequest, "group_by must be 'parent'")
			return
		}

		assignments, err := parents.Assignments(r.Context())
		if err != nil {
			// The flat list still works without parents; the grouped one
			// does not.
			logRequestErrorf(r, "ERROR: resolve project parents: %v", err)
			if groupBy == "parent" {
				writeError(w, http.StatusInternalServerError, "Failed to group projects")
				return
			}
		}

		originVal, ok := parseOrigin(r.URL.Query().Get("origin"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid origin (expected cluster-scan, ci, registry, vendor, manual)")
			return
		}

		if groupBy == "parent" {
			resp, err := chClient.QueryProjectGroups(r.Context(), assignments, page, pageSize, search, tag, originVal)
			if err != nil {
				logRequestErrorf(r, "ERROR: list project groups: %v", err)
				writeError(w, http.StatusInternalServerError, "Failed to fetch project groups")
				return
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}

		resp, err := chClient.QueryProjects(r.Context(), page, pageSize, search, tag, originVal)
		if err != nil {
			logRequestErrorf(r, "ERROR: list projects: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch projects")
			return
		}
		clickhouse.AnnotateParents(resp.Data, assignments)
		writeJSON(w, http.StatusOK, resp)
	})

	// Grouping labels in use, with their reach. Lets the UI render the
	// groupings an instance actually has instead of assuming any exist.
	mux.HandleFunc("GET /api/v1/tags", func(w http.ResponseWriter, r *http.Request) {
		items, err := chClient.QueryTags(r.Context())
		if err != nil {
			logRequestErrorf(r, "ERROR: list tags: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch tags")
			return
		}
		writeJSON(w, http.StatusOK, items)
	})

	// Origin values in use, with their reach (#455). Lets the UI render the
	// origin filters and chips data-driven.
	mux.HandleFunc("GET /api/v1/origins", func(w http.ResponseWriter, r *http.Request) {
		items, err := chClient.QueryOrigins(r.Context())
		if err != nil {
			log.Printf("ERROR: list origins: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch origins")
			return
		}
		writeJSON(w, http.StatusOK, items)
	})

	// ── Project read model (#398) ──────────────────────────────────────────
	//
	// One project as a unit: header stats, its versions, its distinct
	// components and its distinct findings. {name} is the project name as the
	// listing shows it; a name containing "/" (the org/project fallback shape)
	// is sent percent-encoded and arrives decoded through PathValue.
	//
	// Sub-projects are not a separate endpoint: they are
	// GET /api/v1/projects?tag={name}, which exists and paginates.
	//
	// The literal route /projects/license-compliance above is more specific
	// and wins; a project literally named "license-compliance" is therefore
	// unreachable here, which is an acceptable trade for not renaming a
	// shipped endpoint.

	mux.HandleFunc("GET /api/v1/projects/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := sanitizeProjectName(r.PathValue("name"))
		if name == "" {
			writeError(w, http.StatusBadRequest, "Invalid project name")
			return
		}
		detail, err := chClient.QueryProjectDetail(r.Context(), name)
		if err != nil {
			if errors.Is(err, clickhouse.ErrSBOMNotFound) {
				writeError(w, http.StatusNotFound, "Project not found")
				return
			}
			logRequestErrorf(r, "ERROR: project detail for %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch project")
			return
		}
		if assignments, err := parents.Assignments(r.Context()); err != nil {
			logRequestErrorf(r, "ERROR: resolve project parents: %v", err)
		} else {
			clickhouse.AnnotateProjectDetail(detail, assignments)
		}
		writeJSON(w, http.StatusOK, detail)
	})

	mux.HandleFunc("GET /api/v1/projects/{name}/sboms", func(w http.ResponseWriter, r *http.Request) {
		name := sanitizeProjectName(r.PathValue("name"))
		if name == "" {
			writeError(w, http.StatusBadRequest, "Invalid project name")
			return
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		resp, err := chClient.QueryProjectSBOMs(r.Context(), name, page, pageSize)
		if err != nil {
			logRequestErrorf(r, "ERROR: project sboms for %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch project SBOMs")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("GET /api/v1/projects/{name}/vulnerabilities", func(w http.ResponseWriter, r *http.Request) {
		name := sanitizeProjectName(r.PathValue("name"))
		if name == "" {
			writeError(w, http.StatusBadRequest, "Invalid project name")
			return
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
		items, err := chClient.QueryProjectVulnerabilitiesWithOptions(r.Context(), name, scope, opts)
		if err != nil {
			logRequestErrorf(r, "ERROR: project vulnerabilities for %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch project vulnerabilities")
			return
		}
		if exploitOnly {
			items = onlyExploitable(items)
		}
		items = onlySource(items, source)
		writeJSON(w, http.StatusOK, items)
	})

	mux.HandleFunc("GET /api/v1/projects/{name}/packages", func(w http.ResponseWriter, r *http.Request) {
		name := sanitizeProjectName(r.PathValue("name"))
		if name == "" {
			writeError(w, http.StatusBadRequest, "Invalid project name")
			return
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		search := sanitizeSearchTerm(r.URL.Query().Get("search"))
		resp, err := chClient.QueryProjectPackages(r.Context(), name, page, pageSize, search)
		if err != nil {
			logRequestErrorf(r, "ERROR: project packages for %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch project packages")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	// Attribution NOTICE export for a project (#530).
	mux.HandleFunc("GET /api/v1/projects/{name}/notices", func(w http.ResponseWriter, r *http.Request) {
		name := sanitizeProjectName(r.PathValue("name"))
		if name == "" {
			writeError(w, http.StatusBadRequest, "Invalid project name")
			return
		}
		version := r.URL.Query().Get("version")

		targetName, pkgs, err := chClient.QueryProjectPackagesForNotice(r.Context(), name, version)
		if errors.Is(err, clickhouse.ErrSBOMNotFound) {
			writeError(w, http.StatusNotFound, "Project or version not found")
			return
		}
		if err != nil {
			log.Printf("ERROR: project packages for notice %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch packages for notice")
			return
		}

		content := cdResolver.GenerateNoticeWithFallback(r.Context(), targetName, pkgs)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, noticeFilename(targetName)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(content))
	})

	// OpenVEX export of a project (#533): the effective decisions of every
	// version, each under its own SBOM as product. OpenVEX is the only
	// format; ?format=openvex is accepted so both export routes take the
	// same parameter.
	mux.HandleFunc("GET /api/v1/projects/{name}/vex", func(w http.ResponseWriter, r *http.Request) {
		name := sanitizeProjectName(r.PathValue("name"))
		if name == "" {
			writeError(w, http.StatusBadRequest, "Invalid project name")
			return
		}
		if f := r.URL.Query().Get("format"); f != "" && f != vexFormatOpenVEX {
			writeError(w, http.StatusBadRequest, "format must be openvex")
			return
		}
		serveOpenVEX(w, r, "project-"+safeFileName(name), "Project not found", func() (*clickhouse.VEXExport, bool, error) {
			return chClient.QueryProjectVEXExport(r.Context(), name)
		})
	})

	// Project README status badges.
	// First-party Shields-style flat SVGs cached in-process for 1 hour with max-age=3600.
	// Non-existent projects/versions are cached for 2 minutes (negative caching) to mitigate DoS floods.
	badgeCache := newBadgeCache(1*time.Hour, 2*time.Minute)

	mux.HandleFunc("GET /api/v1/badges/projects/{name}/vulnerabilities.svg", handleProjectBadge(
		cfg, chClient, badgeCache, "vuln",
		func(cfg *config.Config, stats *dto.ProjectBadgeStats) (string, string, string) {
			label := cfg.BrandName
			if label == "" {
				label = "BOMHort"
			}
			val := fmt.Sprintf("%d C · %d H · %d M · %d L", stats.CriticalVulns, stats.HighVulns, stats.MediumVulns, stats.LowVulns)
			color := vulnBadgeColor(stats.CriticalVulns, stats.HighVulns, stats.MediumVulns, stats.LowVulns)
			return label, val, color
		},
	))

	mux.HandleFunc("GET /api/v1/badges/projects/{name}/licenses.svg", handleProjectBadge(
		cfg, chClient, badgeCache, "lic",
		func(cfg *config.Config, stats *dto.ProjectBadgeStats) (string, string, string) {
			val, color := licenseBadgeData(stats.Violations, stats.Unknown)
			return "licenses", val, color
		},
	))

	// Projects affected by a specific CVE (including transitive dependencies).
	mux.HandleFunc("GET /api/v1/vulnerabilities/{id}/affected-projects", func(w http.ResponseWriter, r *http.Request) {
		vulnID := r.PathValue("id")
		if !isValidVulnID(vulnID) {
			writeError(w, http.StatusBadRequest, "Invalid vulnerability ID")
			return
		}
		f, status, msg := vulnFilter(r)
		if status != 0 {
			writeError(w, status, msg)
			return
		}
		projects, err := chClient.QueryAffectedProjectsByCVE(r.Context(), vulnID, f)
		if err != nil {
			logRequestErrorf(r, "ERROR: affected projects for %s: %v", sanitizeLogParam(vulnID), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch affected projects")
			return
		}
		writeJSON(w, http.StatusOK, projects)
	})

	// EPSS load state (#64): tells "not loaded" from "no score".
	mux.HandleFunc("GET /api/v1/epss/status", epssStatusHandler(chClient))

	// Dependency usage statistics across all projects.
	mux.HandleFunc("GET /api/v1/stats/dependencies", func(w http.ResponseWriter, r *http.Request) {
		limit := clampPageSize(parseUint64(r.URL.Query().Get("limit"), 50))
		stats, err := chClient.QueryDependencyStats(r.Context(), limit)
		if err != nil {
			logRequestErrorf(r, "ERROR: dependency stats: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch dependency stats")
			return
		}
		writeJSON(w, http.StatusOK, stats)
	})

	// Version skew: packages with inconsistent versions across projects.
	mux.HandleFunc("GET /api/v1/stats/version-skew", func(w http.ResponseWriter, r *http.Request) {
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		search := sanitizeSearchTerm(r.URL.Query().Get("search"))
		resp, err := chClient.QueryVersionSkew(r.Context(), page, pageSize, search)
		if err != nil {
			logRequestErrorf(r, "ERROR: version skew: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch version skew data")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	// Corpus quality and per-tool quality aggregations (#537).
	mux.HandleFunc("GET /api/v1/stats/quality", func(w http.ResponseWriter, r *http.Request) {
		stats, err := chClient.QueryQualityStats(r.Context())
		if err != nil {
			logRequestErrorf(r, "ERROR: quality stats: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch quality stats")
			return
		}
		writeJSON(w, http.StatusOK, stats)
	})

	// VEX statements list with pagination.
	mux.HandleFunc("GET /api/v1/vex/statements", func(w http.ResponseWriter, r *http.Request) {
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))

		resp, err := chClient.QueryVEXStatements(r.Context(), page, pageSize)
		if err != nil {
			logRequestErrorf(r, "ERROR: list vex statements: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch VEX statements")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	// ── License Exceptions (read-only from config file or SBOM dir) ────
	mux.HandleFunc("GET /api/v1/license-exceptions", licenseExceptionsHandler(exceptions))

	// ── Private Vulnerabilities (read-only OSV schema from config file or source) ──
	mux.HandleFunc("GET /api/v1/private-vulnerabilities", privateVulnerabilitiesHandler(privateVulns))

	// ── License Policy (read-only, permissive/copyleft classification) ─
	mux.HandleFunc("GET /api/v1/license-policy", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, license.GetPolicy())
	})

	// ── Remediation SLA Policy (read-only, #411) ──────────────────────
	mux.HandleFunc("GET /api/v1/remediation-policy", remediationPolicyHandler())

	// ── CISA KEV Sync Status (#410) ────────────────────────────────────
	mux.HandleFunc("GET /api/v1/kev/status", kevStatusHandler(!cfg.SkipKEV, chClient))

	// ── Archived GitHub Packages ───────────────────────────────────────
	mux.HandleFunc("GET /api/v1/packages/archived", archivedPackagesHandler(chClient.QueryArchivedPackages))
	mux.HandleFunc("GET /api/v1/packages/archived/repos", func(w http.ResponseWriter, r *http.Request) {
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 20))
		resp, err := chClient.QueryArchivedRepos(r.Context(), page, pageSize)
		if err != nil {
			logRequestErrorf(r, "ERROR: archived repos: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch archived repositories")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("GET /api/v1/packages/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if q == "" {
			writeError(w, http.StatusBadRequest, "Missing required query parameter 'q'")
			return
		}
		q = sanitizeLogParam(q)
		page, _ := strconv.ParseUint(r.URL.Query().Get("page"), 10, 64)
		pageSize, _ := strconv.ParseUint(r.URL.Query().Get("page_size"), 10, 64)
		pageSize = clampPageSize(pageSize)
		result, err := chClient.QueryDependencySearch(r.Context(), q, page, pageSize)
		if err != nil {
			logRequestErrorf(r, "ERROR: package search q=%s: %v", sanitizeLogParam(q), err)
			writeError(w, http.StatusInternalServerError, "Failed to search packages")
			return
		}
		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("GET /api/v1/packages/detail", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if name == "" {
			writeError(w, http.StatusBadRequest, "Missing required query parameter 'name'")
			return
		}
		page, _ := strconv.ParseUint(r.URL.Query().Get("page"), 10, 64)
		pageSize, _ := strconv.ParseUint(r.URL.Query().Get("page_size"), 10, 64)
		pageSize = clampPageSize(pageSize)
		result, err := chClient.QueryPackageDetail(r.Context(), name, page, pageSize)
		if err != nil {
			logRequestErrorf(r, "ERROR: package detail name=%s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch package detail")
			return
		}
		writeJSON(w, http.StatusOK, result)
	})

	// ── Global Search ─────────────────────────────────────────────────
	// Faceted search across packages, projects, vulnerabilities, licenses.
	mux.HandleFunc("GET /api/v1/search", func(w http.ResponseWriter, r *http.Request) {
		q := sanitizeSearchTerm(r.URL.Query().Get("q"))
		if len(q) < minSearchQueryLen {
			writeError(w, http.StatusBadRequest, "Query parameter 'q' must be at least 2 characters")
			return
		}
		limit := clampSearchLimit(parseUint64(r.URL.Query().Get("limit"), 5))
		result, err := chClient.QueryGlobalSearch(r.Context(), q, limit)
		if err != nil {
			logRequestErrorf(r, "ERROR: global search q=%s: %v", sanitizeLogParam(q), err)
			writeError(w, http.StatusInternalServerError, "Failed to perform search")
			return
		}
		writeJSON(w, http.StatusOK, result)
	})

	// ── Cluster Endpoints (#132, #133) ────────────────────────────────

	// List all clusters with summary statistics.
	mux.HandleFunc("GET /api/v1/clusters", func(w http.ResponseWriter, r *http.Request) {
		clusters, err := chClient.QueryClusters(r.Context())
		if err != nil {
			logRequestErrorf(r, "ERROR: list clusters: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch clusters")
			return
		}
		writeJSON(w, http.StatusOK, clusters)
	})

	// Cluster detail stats.
	mux.HandleFunc("GET /api/v1/clusters/{name}/stats", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if name == "" || len(name) > 200 {
			writeError(w, http.StatusBadRequest, "Invalid cluster name")
			return
		}
		stats, err := chClient.QueryClusterStats(r.Context(), name)
		if err != nil {
			logRequestErrorf(r, "ERROR: cluster stats for %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch cluster stats")
			return
		}
		if stats.TotalSBOMs == 0 {
			writeError(w, http.StatusNotFound, "Cluster not found")
			return
		}
		writeJSON(w, http.StatusOK, stats)
	})

	// Cluster findings (#459): /vulnerabilities pinned to one cluster.
	mux.HandleFunc("GET /api/v1/clusters/{name}/vulnerabilities", vulnListHandler(chClient, vulnFilter,
		pathOwner("cluster", func(f *clickhouse.VulnFilter) *[]string { return &f.Clusters })))

	// Cluster SBOMs (paginated).
	mux.HandleFunc("GET /api/v1/clusters/{name}/sboms", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if name == "" || len(name) > 200 {
			writeError(w, http.StatusBadRequest, "Invalid cluster name")
			return
		}
		originVal, ok := parseOrigin(r.URL.Query().Get("origin"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid origin (expected cluster-scan, ci, registry, vendor, manual)")
			return
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		rawKind := strings.TrimSpace(r.URL.Query().Get("workload_kind"))
		workloadKind := canonicalWorkloadKind(rawKind)
		if rawKind != "" && workloadKind == "" {
			writeError(w, http.StatusBadRequest, "Invalid workload kind")
			return
		}
		workloadName := strings.TrimSpace(r.URL.Query().Get("workload_name"))
		workloadUID := strings.TrimSpace(r.URL.Query().Get("workload_uid"))
		if workloadUID != "" && !isValidUUID(workloadUID) {
			writeError(w, http.StatusBadRequest, "Invalid workload UID")
			return
		}
		resp, err := chClient.QueryClusterSBOMs(r.Context(), name, page, pageSize, originVal, workloadKind, workloadName, workloadUID)
		if err != nil {
			logRequestErrorf(r, "ERROR: cluster sboms for %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch cluster SBOMs")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	// ── Namespace Endpoints (#138) ────────────────────────────────────
	// A namespace name is only unique inside a cluster, so every endpoint
	// accepts an optional `?cluster=` filter. Without it the namespace is
	// aggregated across the whole fleet.

	// List all namespaces with summary statistics.
	mux.HandleFunc("GET /api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		cluster := r.URL.Query().Get("cluster")
		if len(cluster) > maxOwnerNameLen {
			writeError(w, http.StatusBadRequest, "Invalid cluster filter")
			return
		}
		namespaces, err := chClient.QueryNamespaces(r.Context(), cluster)
		if err != nil {
			logRequestErrorf(r, "ERROR: list namespaces cluster=%s: %v", sanitizeLogParam(cluster), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch namespaces")
			return
		}
		writeJSON(w, http.StatusOK, namespaces)
	})

	// Namespace detail stats.
	mux.HandleFunc("GET /api/v1/namespaces/{name}/stats", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		cluster := r.URL.Query().Get("cluster")
		if name == "" || len(name) > maxOwnerNameLen || len(cluster) > maxOwnerNameLen {
			writeError(w, http.StatusBadRequest, "Invalid namespace name")
			return
		}
		stats, err := chClient.QueryNamespaceStats(r.Context(), name, cluster)
		if err != nil {
			logRequestErrorf(r, "ERROR: namespace stats for %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch namespace stats")
			return
		}
		if stats.TotalSBOMs == 0 {
			writeError(w, http.StatusNotFound, "Namespace not found")
			return
		}
		writeJSON(w, http.StatusOK, stats)
	})

	// Namespace findings (#459): /vulnerabilities pinned to one namespace;
	// ?cluster= narrows it to the namespace of one cluster.
	mux.HandleFunc("GET /api/v1/namespaces/{name}/vulnerabilities", vulnListHandler(chClient, vulnFilter,
		pathOwner("namespace", func(f *clickhouse.VulnFilter) *[]string { return &f.Namespaces })))

	// Namespace SBOMs (paginated).
	mux.HandleFunc("GET /api/v1/namespaces/{name}/sboms", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		cluster := r.URL.Query().Get("cluster")
		if name == "" || len(name) > maxOwnerNameLen || len(cluster) > maxOwnerNameLen {
			writeError(w, http.StatusBadRequest, "Invalid namespace name")
			return
		}
		originVal, ok := parseOrigin(r.URL.Query().Get("origin"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid origin (expected cluster-scan, ci, registry, vendor, manual)")
			return
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		resp, err := chClient.QueryNamespaceSBOMs(r.Context(), name, cluster, originVal, page, pageSize)
		if err != nil {
			logRequestErrorf(r, "ERROR: namespace sboms for %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch namespace SBOMs")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	// ── Fleet Tree (#138) ─────────────────────────────────────────────
	// The whole cluster → namespace → project hierarchy in one response, so
	// the UI can render the ownership tree without an N+1 of per-cluster calls.
	mux.HandleFunc("GET /api/v1/fleet", func(w http.ResponseWriter, r *http.Request) {
		originVal, ok := parseOrigin(r.URL.Query().Get("origin"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid origin (expected cluster-scan, ci, registry, vendor, manual)")
			return
		}
		tree, err := chClient.QueryFleetTree(r.Context(), originVal)
		if err != nil {
			logRequestErrorf(r, "ERROR: fleet tree: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch fleet tree")
			return
		}
		writeJSON(w, http.StatusOK, tree)
	})

	// ── SBOM Download (#144) ──────────────────────────────────────────
	// Streams the original SBOM file from S3 or local filesystem.
	mux.HandleFunc("GET /api/v1/sboms/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		sbomID := r.PathValue("id")
		if !isValidUUID(sbomID) {
			writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
			return
		}

		sourceFile, err := chClient.QuerySBOMSourceFile(r.Context(), sbomID)
		if err != nil || sourceFile == "" {
			logRequestErrorf(r, "ERROR: sbom download lookup for %s: %v", sanitizeLogParam(sbomID), err)
			writeError(w, http.StatusNotFound, "SBOM not found")
			return
		}

		// Preferred path (#256): serve the byte-exact original captured at
		// ingest. Falls through to the source file when nothing was captured
		// (pre-#256 SBOMs, store disabled) or the blob is unreachable.
		if originals != nil {
			if served := serveStoredOriginal(w, r, chClient, originals, sbomID, sourceFile); served {
				return
			}
		}

		// Determine filename for Content-Disposition.
		filename := filepath.Base(sourceFile)
		if filename == "." || filename == "/" {
			filename = sbomID + ".json"
		}

		// Open the file from S3 or local filesystem.
		if strings.HasPrefix(sourceFile, "s3://") {
			if s3c == nil {
				writeError(w, http.StatusServiceUnavailable, "S3 not configured for downloads")
				return
			}
			bucket, key, parseErr := s3client.ParseURI(sourceFile)
			if parseErr != nil {
				logRequestErrorf(r, "ERROR: sbom download parse URI %s: %v", sanitizeLogParam(sourceFile), parseErr)
				writeError(w, http.StatusInternalServerError, "Invalid source file path")
				return
			}
			rc, err := s3c.GetObject(r.Context(), bucket, key)
			if err != nil {
				logRequestErrorf(r, "ERROR: sbom download S3 get %s: %v", sanitizeLogParam(sourceFile), err)
				writeError(w, http.StatusNotFound, "SBOM file not found in storage")
				return
			}
			defer rc.Close()

			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
			w.WriteHeader(http.StatusOK)
			if _, err := io.Copy(w, rc); err != nil {
				log.Printf("ERROR: sbom download stream for %s: %v", sanitizeLogParam(sbomID), err)
			}
			return
		}

		// Local filesystem.
		if !serveLocalDownload(w, cfg, sbomID, sourceFile) {
			writeError(w, http.StatusNotFound, "SBOM file not found in storage")
			return
		}
	})

	// Push-model SBOM upload (#135). Client pushes SBOM/VEX content directly
	// (e.g. from CI/CD) instead of BOMHort pulling from a filesystem/S3 scan.
	// Routed to the skipScan S3 bucket when one is configured, else written
	// under SBOM_DIR/pushed/, and enqueued as a normal IngestionJob — the
	// parsing-worker processes it exactly like any other job, so no ingestion
	// logic is duplicated here.
	mux.HandleFunc("POST "+uploadPath, uploadHandler(uploadDeps{
		cfg:            cfg,
		store:          chClient,
		imageDedupLock: imageDedupLock,
		s3Store:        uploadS3Store,
		pushBucket:     pushBucket,
		useS3Push:      hasPushBucket,
		localWritable:  localUploadWritable,
		metrics:        m,
	}))

	// Manual source attribution override (#332): the escape hatch for SBOMs
	// whose extraction yielded nothing (Syft dir: scans, pkg:generic roots).
	mux.HandleFunc("PATCH /api/v1/sboms/{id}", patchSBOMSourceHandler(cfg, chClient, chClient))

	// ── Transparency Exchange API (TEA Beta 2) (#534) ─────────────────
	teaSourceDir := ""
	if cfg.HasLocalSBOMDir() {
		teaSourceDir = cfg.SBOMDir
	}
	teaStore := newTEAStore(chClient, originals, s3c, teaSourceDir)
	teaSvc := tea.NewService(teaStore, cfg.TEABaseURL)
	teaHandler := tea.NewHandler(teaSvc, cfg.TEABaseURL)
	mux.Handle("GET /.well-known/tea", teaHandler)
	mux.Handle("HEAD /.well-known/tea", teaHandler)
	mux.Handle("GET /api/v1/tea/", teaHandler)
	mux.Handle("HEAD /api/v1/tea/", teaHandler)
	mux.Handle("GET /api/v1/tea", teaHandler)
	mux.Handle("HEAD /api/v1/tea", teaHandler)
	mux.Handle("GET /tea/", teaHandler)
	mux.Handle("HEAD /tea/", teaHandler)
	mux.Handle("GET /tea", teaHandler)
	mux.Handle("HEAD /tea", teaHandler)

	// CORS + security middleware for Angular dev server.
	// Order (outermost first): request logging/ID → security headers → metrics → rate limit → CORS → auth → mux.
	// Auth sits closest to the mux so 401s still get CORS + security headers + request tracking;
	// metrics sits outside rateLimit/auth so 401/403/429 responses are also recorded.
	handler := loggingAndRequestIDMiddleware(
		securityHeadersMiddleware(
			metricsMiddleware(m,
				rateLimitMiddleware(cfg.RateLimitMax,
					corsMiddleware(cfg,
						authMiddleware(cfg.AuthEnabled, cfg.BadgesPublic, cfg.ServiceToken, cfg.APIKeys, cfg.NamedAPIKeys, mux),
					),
				),
			),
		),
	)

	addr := ":" + strconv.Itoa(cfg.APIPort)
	if cfg.AuthEnabled {
		modes := []string{}
		if cfg.ServiceToken != "" {
			modes = append(modes, "service-token")
		}
		if len(cfg.NamedAPIKeys) > 0 {
			keyNames := make([]string, len(cfg.NamedAPIKeys))
			for i, k := range cfg.NamedAPIKeys {
				keyNames[i] = k.Name
			}
			modes = append(modes, "named-api-keys("+strings.Join(keyNames, ", ")+")")
		}
		if len(cfg.APIKeys) > 0 {
			modes = append(modes, "api-keys("+strconv.Itoa(len(cfg.APIKeys))+")")
		}
		if len(modes) == 0 {
			log.Printf("WARNING: AUTH_ENABLED=true but neither SERVICE_TOKEN nor API_KEYS is configured — ALL authenticated requests will be rejected")
		} else {
			log.Printf("API authentication enabled (modes: %s)", strings.Join(modes, ", "))
		}
	} else {
		log.Println("API authentication disabled (set AUTH_ENABLED=true to enforce)")
	}
	log.Printf("API Gateway listening on %s", addr)
	// No WriteTimeout: it would also cap the body read of a slow upload of
	// MaxUploadSizeMB. Slow queries are bounded by max_execution_time and
	// the request context, which is cancelled when the client disconnects.
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

// archivedPackagesHandler serves GET /api/v1/packages/archived. `sbom_id`
// scopes the list to one SBOM; the detail page asks for exactly that and
// used to pull the corpus-wide list (~100k rows) on every visit.
func archivedPackagesHandler(query func(context.Context, string) ([]clickhouse.ArchivedPackageInfo, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sbomID := r.URL.Query().Get("sbom_id")
		if sbomID != "" && !isValidUUID(sbomID) {
			writeError(w, http.StatusBadRequest, "Invalid sbom_id format")
			return
		}
		packages, err := query(r.Context(), sbomID)
		if err != nil {
			logRequestErrorf(r, "ERROR: archived packages: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch archived packages")
			return
		}
		writeJSON(w, http.StatusOK, packages)
	}
}

// writeJSON encodes v as the response with the given status. The status is
// only sent with the first byte of the body: json.Encoder writes nothing when
// v cannot be encoded (a NaN, for instance), so that case can still become a
// 500 instead of the given status with an empty body. The encoder writes the
// document in one call from its pooled buffer, so there is no extra copy of
// the response. A failed write is logged; the status is out by then.
func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	dw := &deferredStatusWriter{w: w, status: status}
	err := json.NewEncoder(dw).Encode(v)
	switch {
	case err == nil:
	case !dw.started:
		log.Printf("ERROR: Failed to encode JSON response: %v", err)
		writeError(w, http.StatusInternalServerError, "Failed to encode response")
	default:
		log.Printf("ERROR: Failed to write JSON response: %v", err)
	}
}

// deferredStatusWriter sends the JSON content type and the status on the
// first Write.
type deferredStatusWriter struct {
	w       http.ResponseWriter
	status  int
	started bool
}

func (d *deferredStatusWriter) Write(p []byte) (int, error) {
	if !d.started {
		d.started = true
		d.w.Header().Set("Content-Type", "application/json")
		d.w.WriteHeader(d.status)
	}
	return d.w.Write(p)
}

// vexFormatOpenVEX is the ?format= value of the VEX export routes (#533).
const vexFormatOpenVEX = "openvex"

// serveOpenVEX writes the decisions load returns as one OpenVEX document,
// offered for download as <name>.openvex.json, or 404 with notFound when the
// SBOM or project does not exist. Failures are logged with r's request ID.
func serveOpenVEX(w http.ResponseWriter, r *http.Request, name, notFound string, load func() (*clickhouse.VEXExport, bool, error)) {
	export, found, err := load()
	if err != nil {
		logRequestErrorf(r, "ERROR: vex export %s: %v", sanitizeLogParam(name), err)
		writeError(w, http.StatusInternalServerError, "Failed to export VEX")
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, notFound)
		return
	}
	doc, err := vex.Export(export.Statements, export.Issued)
	if err != nil {
		logRequestErrorf(r, "ERROR: vex export %s: %v", sanitizeLogParam(name), err)
		writeError(w, http.StatusInternalServerError, "Failed to export VEX")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.openvex.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc)
}

// safeFileName keeps a value usable inside a quoted Content-Disposition
// filename: anything but letters, digits, '.', '_' and '-' becomes '-'.
func safeFileName(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			return r
		}
		return '-'
	}, s)
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func parseUint64(s string, fallback uint64) uint64 {
	if s == "" {
		return fallback
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return fallback
	}
	return v
}

func parseUint8(s string, fallback uint8) uint8 {
	if s == "" {
		return fallback
	}
	v, err := strconv.ParseUint(s, 10, 8)
	if err != nil {
		return fallback
	}
	return uint8(v)
}

// clampPageSize enforces a maximum page size to prevent abusive queries.
// parseScope validates the optional ?scope= dependency filter. "" means no
// filter; anything outside the depgraph vocabulary is rejected.
func parseScope(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	if !depgraph.IsValidScope(raw) {
		return "", false
	}
	return raw, true
}

// parseOrigin validates the optional ?origin= filter (#455). "" means no
// filter; anything outside the origin vocabulary is rejected.
func parseOrigin(raw string) (string, bool) {
	raw = originpkg.Normalize(raw)
	if raw == "" {
		return "", true
	}
	if !originpkg.IsValid(raw) {
		return "", false
	}
	return raw, true
}

func clampPageSize(v uint64) uint64 {
	const maxPageSize = 500
	if v == 0 {
		return 50
	}
	if v > maxPageSize {
		return maxPageSize
	}
	return v
}

// minSearchQueryLen is the minimum length for a global search query.
const minSearchQueryLen = 2

// maxOwnerNameLen bounds cluster/namespace names taken from the URL. They are
// LowCardinality(String) columns fed from operator configuration, so anything
// longer is a malformed request, not a legitimate lookup.
const maxOwnerNameLen = 200

// clampSearchLimit bounds the per-facet result limit for global search.
func clampSearchLimit(v uint64) uint64 {
	const maxSearchLimit = 50
	if v == 0 {
		return 5
	}
	if v > maxSearchLimit {
		return maxSearchLimit
	}
	return v
}

// sanitizeSearchTerm cleans a user-provided search string.
// It trims whitespace, enforces a maximum length, and removes characters
// that could be used for XSS or injection attacks.
func sanitizeSearchTerm(s string) string {
	s = strings.TrimSpace(s)
	// Limit length to prevent abuse.
	const maxLen = 200
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	// Remove characters that have no business in a project name search:
	// HTML tags, script injections, null bytes, etc.
	s = strings.NewReplacer(
		"<", "", ">", "", "&", "", "\"", "", "'", "",
		";", "", "\x00", "", "\\", "",
	).Replace(s)
	return s
}

// sanitizeProjectName prepares a project name for an exact-match lookup
// (#398). It is deliberately *not* sanitizeSearchTerm: a project name is an
// identity, and stripping characters from it would make some projects
// unreachable — the org/project fallback shape contains "/", and nothing
// stops an operator naming a project with "&". The value only ever travels
// as a bound parameter, so the concern is not SQL but garbage: control
// characters, and a length no real name reaches.
func sanitizeProjectName(s string) string {
	s = strings.TrimSpace(s)
	const maxLen = 256
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// isValidUUID checks whether the given string matches UUID format.
func isValidUUID(s string) bool {
	return s != "" && uuidPattern.MatchString(s)
}

// recognizedWorkloadKinds maps lowercase workload kinds to their canonical Kubernetes casing (#458).
var recognizedWorkloadKinds = map[string]string{
	"deployment":            "Deployment",
	"daemonset":             "DaemonSet",
	"statefulset":           "StatefulSet",
	"job":                   "Job",
	"cronjob":               "CronJob",
	"pod":                   "Pod",
	"replicaset":            "ReplicaSet",
	"replicationcontroller": "ReplicationController",
	"rollout":               "Rollout",
}

func canonicalWorkloadKind(kind string) string {
	if kind == "" {
		return ""
	}
	return recognizedWorkloadKinds[strings.ToLower(strings.TrimSpace(kind))]
}

// isValidVulnID checks whether the string is a valid vulnerability identifier
// (CVE-xxxx-xxxx, GHSA-xxxx, OSV-xxxx, etc.).
func isValidVulnID(s string) bool {
	return s != "" && vulnIDPattern.MatchString(s)
}

// sanitizeLogParam strips newlines and control characters to prevent log injection.
// It removes all Unicode control characters (C0, C1, DEL) such as CRLF and ANSI escapes,
// and truncates strings exceeding 200 runes to prevent log flooding.
func sanitizeLogParam(s string) string {
	return sanitize.LogParam(s)
}

// responseRecorder wraps http.ResponseWriter to capture the HTTP status code.
type responseRecorder struct {
	http.ResponseWriter
	statusCode  int
	wroteHeader bool
}

func (rec *responseRecorder) WriteHeader(code int) {
	if rec.wroteHeader {
		return
	}
	rec.wroteHeader = true
	rec.statusCode = code
	rec.ResponseWriter.WriteHeader(code)
}

func (rec *responseRecorder) Write(p []byte) (int, error) {
	if !rec.wroteHeader {
		rec.WriteHeader(http.StatusOK)
	}
	return rec.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach optional features such as
// Hijack and deadlines on the underlying server writer.
func (rec *responseRecorder) Unwrap() http.ResponseWriter { return rec.ResponseWriter }

type flushingResponseRecorder struct {
	*responseRecorder
	flusher http.Flusher
}

func (rec *flushingResponseRecorder) Flush() {
	if !rec.wroteHeader {
		rec.WriteHeader(http.StatusOK)
	}
	rec.flusher.Flush()
}

func newResponseRecorder(w http.ResponseWriter) (*responseRecorder, http.ResponseWriter) {
	rec := &responseRecorder{ResponseWriter: w, statusCode: http.StatusOK}
	if flusher, ok := w.(http.Flusher); ok {
		return rec, &flushingResponseRecorder{responseRecorder: rec, flusher: flusher}
	}
	return rec, rec
}

type requestIDContextKey struct{}

func requestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDContextKey{}).(string)
	return id
}

func logRequestError(r *http.Request, message string, err error) {
	message = sanitizeLogParam(message)
	errText := ""
	if err != nil {
		errText = sanitizeLogParam(err.Error())
	}
	if reqID := requestIDFromContext(r.Context()); reqID != "" {
		log.Printf("%s req_id=%s: %s", message, sanitizeLogParam(reqID), errText)
		return
	}
	log.Printf("%s: %s", message, errText)
}

func logRequestErrorf(r *http.Request, format string, args ...any) {
	message := sanitizeLogParam(fmt.Sprintf(format, args...))
	if reqID := requestIDFromContext(r.Context()); reqID != "" {
		log.Printf("req_id=%s %s", sanitizeLogParam(reqID), message)
		return
	}
	log.Print(message)
}

// loggingAndRequestIDMiddleware injects or propagates X-Request-ID, tags the
// request context, and writes a redacted access log entry upon completion.
// Authorization headers and request/response bodies are never logged.
func loggingAndRequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := sanitizeLogParam(strings.TrimSpace(r.Header.Get("X-Request-ID")))
		if reqID == "" || len(reqID) > 64 {
			reqID = uuid.NewString()
		}

		w.Header().Set("X-Request-ID", reqID)

		rec, wrappedWriter := newResponseRecorder(w)

		start := time.Now()
		ctx := context.WithValue(r.Context(), requestIDContextKey{}, reqID)
		next.ServeHTTP(wrappedWriter, r.WithContext(ctx))
		duration := time.Since(start)

		log.Printf("ACCESS: %s %s status=%d duration=%s ip=%s req_id=%s",
			sanitizeLogParam(r.Method),
			sanitizeLogParam(r.URL.Path),
			rec.statusCode,
			duration,
			sanitizeLogParam(clientIP(r)),
			reqID,
		)
	})
}

// securityHeadersMiddleware adds standard security headers to every response.
func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-XSS-Protection", "0") // Modern browsers: CSP replaces this
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

// isSBOMPatchPath reports whether the request path matches /api/v1/sboms/{id}.
func isSBOMPatchPath(p string) bool {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) == 4 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "sboms" {
		return isValidUUID(parts[3])
	}
	return false
}

// corsMiddleware handles CORS with configurable allowed origins, methods, headers,
// credentials, and preflight max-age (#136).
func corsMiddleware(cfg *config.Config, next http.Handler) http.Handler {
	allowedOrigins := "*"
	maxAge := 86400
	allowedMethodsCfg := ""
	allowedHeadersCfg := ""
	allowCredentials := false

	if cfg != nil {
		allowedOrigins = cfg.CORSAllowedOrigins
		maxAge = cfg.CORSMaxAge
		allowedMethodsCfg = cfg.CORSAllowedMethods
		allowedHeadersCfg = cfg.CORSAllowedHeaders
		allowCredentials = cfg.CORSAllowCredentials
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		matchedSpecificOrigin := false

		if allowedOrigins == "*" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		} else if origin != "" {
			for _, allowed := range strings.Split(allowedOrigins, ",") {
				if strings.TrimSpace(allowed) == origin {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Vary", "Origin")
					matchedSpecificOrigin = true
					break
				}
			}
		}

		// Access-Control-Allow-Credentials: only valid with explicit origins,
		// never with wildcard "*" (W3C CORS specification).
		if allowCredentials && matchedSpecificOrigin {
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}

		// Allowed methods: use configured methods if provided, otherwise route-specific defaults.
		allowedMethods := allowedMethodsCfg
		if allowedMethods == "" {
			allowedMethods = "GET, HEAD, OPTIONS"
			if r.URL.Path == uploadPath || (strings.HasPrefix(r.URL.Path, "/api/v1/sboms/") && strings.HasSuffix(r.URL.Path, "/evidence")) {
				allowedMethods = "GET, POST, OPTIONS"
			} else if isSBOMPatchPath(r.URL.Path) {
				allowedMethods = "GET, HEAD, PATCH, OPTIONS"
			}
		} else {
			parts := strings.Split(allowedMethodsCfg, ",")
			norm := make([]string, 0, len(parts))
			for _, p := range parts {
				m := strings.ToUpper(strings.TrimSpace(p))
				if m != "" {
					norm = append(norm, m)
				}
			}
			allowedMethods = strings.Join(norm, ", ")
		}
		w.Header().Set("Access-Control-Allow-Methods", allowedMethods)

		// Allowed headers: use configured headers if provided, otherwise default set.
		allowedHeaders := allowedHeadersCfg
		if allowedHeaders == "" {
			allowedHeaders = "Content-Type, Authorization, X-Service-Token, X-API-Key, X-Filename, X-Evidence-Ref, X-Request-ID"
		}
		w.Header().Set("Access-Control-Allow-Headers", allowedHeaders)
		w.Header().Set("Access-Control-Expose-Headers", "X-Request-ID")
		w.Header().Set("Access-Control-Max-Age", strconv.Itoa(maxAge))

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// rateLimitMiddleware implements a simple per-IP sliding-window rate limiter.
// Allows maxRequests per 10 seconds per IP; maxRequests <= 0 disables it.
func rateLimitMiddleware(maxRequests int, next http.Handler) http.Handler {
	if maxRequests <= 0 {
		return next
	}
	type visitor struct {
		count    int
		windowAt time.Time
	}
	var (
		mu       sync.Mutex
		visitors = make(map[string]*visitor)
	)

	const window = 10 * time.Second

	// Background cleanup every 60 seconds to prevent memory leak.
	go func() {
		for {
			time.Sleep(60 * time.Second)
			mu.Lock()
			now := time.Now()
			for ip, v := range visitors {
				if now.Sub(v.windowAt) > window*6 {
					delete(visitors, ip)
				}
			}
			mu.Unlock()
		}
	}()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)

		mu.Lock()
		v, exists := visitors[ip]
		now := time.Now()
		if !exists || now.Sub(v.windowAt) > window {
			visitors[ip] = &visitor{count: 1, windowAt: now}
			mu.Unlock()
		} else {
			v.count++
			if v.count > maxRequests {
				mu.Unlock()
				w.Header().Set("Retry-After", "10")
				writeError(w, http.StatusTooManyRequests, "Rate limit exceeded")
				return
			}
			mu.Unlock()
		}

		next.ServeHTTP(w, r)
	})
}

// authPublicPaths lists request paths that bypass authentication even when
// AUTH_ENABLED=true. K8s probes and CORS preflight must always succeed.
// /.well-known/tea is public per the TEA discovery specification (#534).
var authPublicPaths = map[string]struct{}{
	"/healthz":         {},
	"/livez":           {},
	"/readyz":          {},
	"/.well-known/tea": {},
}

// isBadgePath checks if a request path strictly matches the public badge endpoints:
//
//	/api/v1/badges/projects/{name}/vulnerabilities.svg
//	/api/v1/badges/projects/{name}/licenses.svg
//
// It checks the suffix after the prefix so project names containing slashes
// (e.g. org/repo or encoded org%2Frepo) match correctly.
func isBadgePath(path string) bool {
	const prefix = "/api/v1/badges/projects/"
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	sub := path[len(prefix):]
	if strings.HasSuffix(sub, "/vulnerabilities.svg") {
		name := strings.TrimSuffix(sub, "/vulnerabilities.svg")
		return strings.Trim(name, "/") != ""
	}
	if strings.HasSuffix(sub, "/licenses.svg") {
		name := strings.TrimSuffix(sub, "/licenses.svg")
		return strings.Trim(name, "/") != ""
	}
	return false
}

// authMiddleware enforces authentication when enabled. Accepts any of:
//   - Authorization: Bearer <service-token>
//   - X-Service-Token: <service-token>
//   - X-API-Key: <api-key>
//
// All comparisons use constant-time equality to prevent timing attacks.
// When AUTH_ENABLED=false, this middleware is a no-op pass-through.
// When badgesPublic=true, GET requests matching exact badge paths bypass authentication.
func authMiddleware(enabled bool, badgesPublic bool, serviceToken string, apiKeys []string, namedKeys []apikey.Key, next http.Handler) http.Handler {
	if !enabled {
		return next
	}

	// Pre-compute byte slices for constant-time comparison.
	serviceTokenBytes := []byte(serviceToken)
	apiKeyBytes := make([][]byte, len(apiKeys))
	for i, k := range apiKeys {
		apiKeyBytes[i] = []byte(k)
	}
	namedKeyBytes := make([][]byte, len(namedKeys))
	for i, k := range namedKeys {
		namedKeyBytes[i] = []byte(k.Secret)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Public paths bypass auth (health probes).
		if _, ok := authPublicPaths[r.URL.Path]; ok {
			next.ServeHTTP(w, r)
			return
		}
		// Badges bypass auth when BADGES_PUBLIC=true for GET requests on badge paths.
		if badgesPublic && r.Method == http.MethodGet && isBadgePath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		// CORS preflight bypasses auth (cors middleware handles OPTIONS).
		if r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}

		// Extract candidate credential from any supported header.
		var presented []byte
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			presented = []byte(strings.TrimPrefix(h, "Bearer "))
		} else if h := r.Header.Get("X-Service-Token"); h != "" {
			presented = []byte(h)
		} else if h := r.Header.Get("X-API-Key"); h != "" {
			presented = []byte(h)
		}

		if len(presented) == 0 {
			log.Printf("AUTH: missing credential on %s %s from %s",
				sanitizeLogParam(r.Method), sanitizeLogParam(r.URL.Path), sanitizeLogParam(clientIP(r)))
			w.Header().Set("WWW-Authenticate", `Bearer realm="bomhort"`)
			writeError(w, http.StatusUnauthorized, "Authentication required")
			return
		}

		// Service token check (constant-time).
		if len(serviceTokenBytes) > 0 && subtle.ConstantTimeCompare(presented, serviceTokenBytes) == 1 {
			next.ServeHTTP(w, r)
			return
		}

		// Named API keys check (constant-time over each configured key secret).
		for i, k := range namedKeyBytes {
			if subtle.ConstantTimeCompare(presented, k) == 1 {
				ctx := apikey.WithKey(r.Context(), &namedKeys[i])
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}

		// API key check (constant-time over each configured key).
		for _, k := range apiKeyBytes {
			if subtle.ConstantTimeCompare(presented, k) == 1 {
				next.ServeHTTP(w, r)
				return
			}
		}

		log.Printf("AUTH: invalid credential on %s %s from %s",
			sanitizeLogParam(r.Method), sanitizeLogParam(r.URL.Path), sanitizeLogParam(clientIP(r)))
		writeError(w, http.StatusUnauthorized, "Invalid credentials")
	})
}

// clientIP returns the address the trusted proxy saw: X-Real-IP, else the
// LAST X-Forwarded-For entry (the proxy appends it; earlier entries are
// client-supplied and spoofable), else the TCP peer. Proxy headers are only
// honoured when the peer is a private or loopback address — a proxy or an
// ingress in the cluster — so a client reaching the gateway directly cannot
// pick its own rate-limit bucket (#484).
func clientIP(r *http.Request) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	if ip := net.ParseIP(peer); ip == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
		return peer
	}
	if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" {
			return ip
		}
	}
	return peer
}

// pinger is the minimal surface readyzHandler needs, kept small for testing.
type pinger interface {
	Ping(ctx context.Context) error
}

// livezHandler reports process liveness. It never touches external systems.
func livezHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}
}

// readyzHandler reports readiness based on ClickHouse connectivity.
func readyzHandler(p pinger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := p.Ping(ctx); err != nil {
			logRequestErrorf(r, "ERROR: readiness check failed: %v", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"unavailable","reason":"clickhouse"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}
}

// queryOverride returns a trimmed query parameter, or fallback when the
// parameter is absent or blank. Blank is treated as absent so that a
// client sending "?namespace=" cannot blank out the configured default
// while a client omitting it entirely inherits it -- two spellings of the
// same intent must not produce different data.
func queryOverride(r *http.Request, param, fallback string) string {
	if v := strings.TrimSpace(r.URL.Query().Get(param)); v != "" {
		return v
	}
	return fallback
}

// paramOrHeader reads a parameter from the query string first, falling back to
// the first non-empty header in headers.
func paramOrHeader(r *http.Request, param string, headers ...string) string {
	if v := strings.TrimSpace(r.URL.Query().Get(param)); v != "" {
		return v
	}
	for _, h := range headers {
		if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
			return v
		}
	}
	return ""
}

// uploadStore is the minimal surface uploadHandler needs, kept small for testing.
type uploadStore interface {
	HashExists(ctx context.Context, hash string) (bool, error)
	FindImageByDigest(ctx context.Context, digest string) (*clickhouse.ImageSBOMRef, error)
	FindImageByDigestOwner(ctx context.Context, digest, imageRef, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*clickhouse.ImageSBOMRef, error)
	FindPendingImageJob(ctx context.Context, digest, imageRef, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*models.IngestionJob, error)
	FindSBOMByHash(ctx context.Context, hash string) (*clickhouse.ImageSBOMRef, error)
	FindSBOMByID(ctx context.Context, sbomID string) (*clickhouse.ImageSBOMRef, error)
	CloneImageSBOM(ctx context.Context, source clickhouse.ImageSBOMRef, contentKey, digest, imageRef, sourceRepo, sourceRef, cluster, namespace, project, parent, origin, uploadedBy string, tags []string, workloadKind, workloadName, workloadUID string) (string, error)
	VEXTargetHashExists(ctx context.Context, hash, sbomID string) (bool, error)
	FindSBOMByHashOwner(ctx context.Context, hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*clickhouse.ImageSBOMRef, error)
	FindPendingSBOMJob(ctx context.Context, hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*models.IngestionJob, error)
	EnqueueJobs(ctx context.Context, jobs []models.IngestionJob) error
}

// uploadObjectStore is the minimal S3 write surface uploadHandler needs to
// route push-model uploads (#135) to a skipScan bucket, kept small for
// testing (mirrors uploadStore/pinger).
type uploadObjectStore interface {
	PutObject(ctx context.Context, bucket, key string, body io.Reader, size int64) error
	RemoveObject(ctx context.Context, bucket, key string) error
}

// findS3PushBucket returns the S3 bucket configured as the push-upload target
// (skipScan: true), if any. Only one push bucket is supported; if multiple
// are configured, the first one (in config order) wins and a warning is
// logged so the misconfiguration is visible at startup.
func findS3PushBucket(buckets []config.S3BucketConfig) (config.S3BucketConfig, bool) {
	var found []config.S3BucketConfig
	for _, b := range buckets {
		if b.SkipScan {
			found = append(found, b)
		}
	}
	if len(found) == 0 {
		return config.S3BucketConfig{}, false
	}
	if len(found) > 1 {
		names := make([]string, len(found))
		for i, b := range found {
			names[i] = b.Name
		}
		log.Printf("WARNING: multiple skipScan S3 buckets configured (%s) — only one push-upload target is supported, using %q", strings.Join(names, ", "), found[0].Name)
	}
	return found[0], true
}

// isDirWritable checks whether dir is writable by creating it (if missing)
// and writing + removing a throwaway temp file — the same technique the
// local upload fallback itself uses to persist pushed content, so this
// startup check exercises the exact path a real request would take.
func isDirWritable(dir string) bool {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false
	}
	f, err := os.CreateTemp(dir, ".write-test-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// resolveUploadStorage decides where push uploads (#135) are stored: the
// skipScan S3 bucket when there is one and the S3 client is usable, else
// SBOM_DIR/pushed/ when that is writable.
//
// The local fallback is only offered when SBOM_DIR is a directory the parsing
// workers share (cfg.HasLocalSBOMDir). Writability alone does not show that:
// with no volume mounted the gateway can still create SBOM_DIR in its own
// container filesystem, would answer 202 and would queue a file no worker can
// ever open (#590).
func resolveUploadStorage(cfg *config.Config, s3Available bool) (pushBucket config.S3BucketConfig, useS3Push, localWritable bool) {
	pushBucket, useS3Push = findS3PushBucket(cfg.S3Buckets)
	if !s3Available {
		useS3Push = false // S3 client failed to initialize — fall back to local only
	}
	localWritable = cfg.HasLocalSBOMDir() && isDirWritable(filepath.Join(cfg.SBOMDir, "pushed"))
	return pushBucket, useS3Push, localWritable
}

// localHashLock serialises content-hash dedup when no Lease-backed lock exists.
var localHashLock = claimlock.LocalKeyed()

// uploadDeps bundles uploadHandler's runtime dependencies and the storage-
// routing decision resolved once at startup (see resolveUploadStorage),
// instead of six positional constructor
// parameters — two of them bools, which read ambiguously and are easy to
// transpose by accident at the call site.
type uploadDeps struct {
	metrics *metrics.Metrics
	cfg     *config.Config

	store          uploadStore
	imageDedupLock claimlock.KeyedLocker
	s3Store        uploadObjectStore

	// pushBucket is the resolved skipScan S3 bucket to push uploads to.
	// Only meaningful when useS3Push is true; zero value otherwise.
	pushBucket config.S3BucketConfig
	// useS3Push is true when pushBucket is a valid push target and s3Store
	// is usable — uploads route to S3 instead of the local fallback.
	useS3Push bool
	// localWritable is true when cfg.SBOMDir/pushed is a shared directory
	// (see resolveUploadStorage) and writable — the local-filesystem
	// fallback used when useS3Push is false.
	localWritable bool

	// bodyReadTimeout overrides the idle body-read timeout in tests. Zero uses
	// uploadBodyIdleTimeout; each successful read resets the deadline so a large
	// upload that continues to make progress is not capped by a total duration.
	bodyReadTimeout time.Duration
}

const uploadBodyIdleTimeout = 2 * time.Minute

type uploadBodyDeadlineReader struct {
	body       io.ReadCloser
	controller *http.ResponseController
	timeout    time.Duration
	disabled   bool
}

func (r *uploadBodyDeadlineReader) Read(p []byte) (int, error) {
	if !r.disabled && r.timeout > 0 {
		if err := r.controller.SetReadDeadline(time.Now().Add(r.timeout)); err != nil {
			if errors.Is(err, http.ErrNotSupported) {
				r.disabled = true
			} else {
				return 0, err
			}
		}
	}

	n, err := r.body.Read(p)
	if err != nil && !r.disabled {
		// A timed-out body must not leave the connection's read deadline expired
		// while the handler writes the error response.
		_ = r.controller.SetReadDeadline(time.Time{})
	}
	return n, err
}

func (r *uploadBodyDeadlineReader) Close() error { return r.body.Close() }

// uploadHandler implements push-model SBOM/VEX upload (#135). It authenticates
// via the standard middleware chain, hashes and dedups the body against
// ClickHouse, persists it to whichever push-storage backend is configured —
// a dedicated skipScan S3 bucket, or SBOM_DIR/pushed/ as a local fallback —
// and enqueues a normal IngestionJob. The existing parsing-worker picks it up
// unmodified, whether the source is s3:// or a local path — no ingestion
// logic is duplicated here.
func uploadHandler(deps uploadDeps) http.HandlerFunc {
	cfg := deps.cfg
	store := deps.store
	s3Store := deps.s3Store
	pushBucket := deps.pushBucket
	useS3Push := deps.useS3Push
	localWritable := deps.localWritable

	var sem chan struct{}
	if cfg != nil && cfg.MaxConcurrentUploads > 0 {
		sem = make(chan struct{}, cfg.MaxConcurrentUploads)
	}

	return func(w http.ResponseWriter, r *http.Request) {
		// A write endpoint being open by default is a real risk, independent of
		// authMiddleware's default-off posture (which is an accepted default for
		// a read-only API). Refuse to serve uploads unless AUTH_ENABLED=true,
		// regardless of whether the global middleware would otherwise let the
		// request through.
		if !cfg.AuthEnabled {
			log.Printf("AUTH: rejected upload from %s — AUTH_ENABLED=false", sanitizeLogParam(clientIP(r)))
			writeError(w, http.StatusForbidden, "Upload requires AUTH_ENABLED=true")
			return
		}

		if sem != nil {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			default:
				w.Header().Set("Retry-After", "5")
				writeError(w, http.StatusTooManyRequests, "Too many concurrent uploads in progress, please retry shortly")
				return
			}
		}

		if !useS3Push && !localWritable {
			msg := "No upload storage configured — set S3_BUCKETS with a skipScan bucket, or ensure SBOM_DIR is writable"
			if !cfg.HasLocalSBOMDir() {
				msg = "No upload storage configured — set S3_BUCKETS with a skipScan bucket (this instance has no shared SBOM_DIR to fall back to)"
			}
			writeError(w, http.StatusServiceUnavailable, msg)
			return
		}

		filename := filepath.Base(strings.TrimSpace(r.Header.Get("X-Filename")))
		if filename == "" || filename == "." || filename == "/" {
			writeError(w, http.StatusBadRequest, "X-Filename header is required")
			return
		}

		fileType, ok := repo.ClassifyFileType(filename)
		if !ok {
			writeError(w, http.StatusBadRequest, "Unsupported file type: filename must end in .spdx.json, .cdx.json, .openvex.json, .vex.json, or .json")
			return
		}
		imageRef, imageDigest := "", ""
		if values := r.URL.Query()["image"]; len(values) > 1 {
			writeError(w, http.StatusBadRequest, "?image= may be specified only once")
			return
		}
		if rawImage := strings.TrimSpace(r.URL.Query().Get("image")); rawImage != "" {
			if fileType == models.JobTypeVEX {
				writeError(w, http.StatusBadRequest, "?image= is only valid for SBOM uploads")
				return
			}
			var err error
			imageRef, imageDigest, err = imageid.ParseRef(rawImage)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		authKey := apikey.FromContext(r.Context())

		defaultOrigin := cfg.Origin
		defaultCluster := cfg.ClusterName
		defaultNamespace := cfg.Namespace
		defaultProject := cfg.Project

		if authKey != nil {
			if d := authKey.Scope.DefaultOrigin(); d != "" {
				defaultOrigin = d
			}
			if d := authKey.Scope.DefaultCluster(); d != "" {
				defaultCluster = d
			}
			if d := authKey.Scope.DefaultNamespace(); d != "" {
				defaultNamespace = d
			}
			if d := authKey.Scope.DefaultProject(); d != "" {
				defaultProject = d
			}
		}

		if len(r.URL.Query()["origin"]) > 1 {
			writeError(w, http.StatusBadRequest, "?origin= may be specified only once")
			return
		}
		uploadOrigin := originpkg.Normalize(queryOverride(r, "origin", defaultOrigin))
		if uploadOrigin != "" && !originpkg.IsValid(uploadOrigin) {
			writeError(w, http.StatusBadRequest, "origin must be one of cluster-scan, ci, registry, vendor, manual")
			return
		}

		// Stage the body in a local temp file for hashing + content validation
		// regardless of the final destination. When pushing to S3 there's no
		// same-volume rename to worry about, so stage in the OS temp dir; when
		// falling back to local storage, stage inside SBOM_DIR/pushed so the
		// final move is an atomic same-volume os.Rename. The ".tmp" suffix
		// keeps ClassifyFileType from ever matching this file if a concurrent
		// local Scan() walks pushedDir mid-upload.
		stagingDir := ""
		if !useS3Push {
			stagingDir = filepath.Join(cfg.SBOMDir, "pushed")
			if err := os.MkdirAll(stagingDir, 0o755); err != nil {
				logRequestErrorf(r, "ERROR: upload mkdir %s: %v", sanitizeLogParam(stagingDir), err)
				writeError(w, http.StatusInternalServerError, "Failed to store upload")
				return
			}
		}
		tmp, err := os.CreateTemp(stagingDir, "upload-*.tmp")
		if err != nil {
			logRequestErrorf(r, "ERROR: upload tempfile create in %q: %v", sanitizeLogParam(stagingDir), err)
			writeError(w, http.StatusInternalServerError, "Failed to store upload")
			return
		}
		tmpPath := tmp.Name()
		defer func() {
			_ = tmp.Close()
			_ = os.Remove(tmpPath) // no-op once the local fallback has renamed it into place below
		}()

		// An upload the worker would refuse must be rejected here, not accepted with 202.
		limitMB := cfg.MaxUploadSizeMB
		if cfg.MaxDocumentSizeMB > 0 && cfg.MaxDocumentSizeMB < limitMB {
			limitMB = cfg.MaxDocumentSizeMB
		}
		maxBytes := int64(limitMB) * 1024 * 1024
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		bodyReadTimeout := deps.bodyReadTimeout
		if bodyReadTimeout <= 0 {
			bodyReadTimeout = uploadBodyIdleTimeout
		}
		r.Body = &uploadBodyDeadlineReader{
			body:       r.Body,
			controller: http.NewResponseController(w),
			timeout:    bodyReadTimeout,
		}
		hasher := sha256.New()
		n, err := io.Copy(io.MultiWriter(tmp, hasher), r.Body)
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "Upload exceeds max size of "+strconv.Itoa(limitMB)+"MB")
				return
			}
			logRequestErrorf(r, "ERROR: upload read for %s: %v", sanitizeLogParam(filename), err)
			writeError(w, http.StatusInternalServerError, "Failed to read upload body")
			return
		}
		if n == 0 {
			writeError(w, http.StatusBadRequest, "Empty request body")
			return
		}

		hash := hex.EncodeToString(hasher.Sum(nil))
		process := func(w http.ResponseWriter, r *http.Request) {
			// Load the queue's content-hash state before ownership-aware reuse.
			// VEX duplicates are checked after explicit target authorization.
			//
			// For non-image uploads this check is not atomic with EnqueueJobs; the
			// worker's SBOMExists/VEXDocumentExists guards make a duplicate harmless.
			exists, err := store.HashExists(r.Context(), hash)
			if err != nil {
				logRequestErrorf(r, "ERROR: upload hash check for %s: %v", sanitizeLogParam(filename), err)
				writeError(w, http.StatusInternalServerError, "Failed to check for duplicate upload")
				return
			}

			// Validate content before persisting/enqueueing so bad uploads fail
			// fast with a 400 instead of a 202 that silently fails in the worker
			// minutes later. This intentionally stays lightweight: a full parse
			// (package/component extraction) belongs to the parsing-worker, not
			// here — duplicating it would undercut the point of the push model,
			// which is to reuse the existing ingestion pipeline unmodified.
			if _, err := tmp.Seek(0, io.SeekStart); err != nil {
				logRequestErrorf(r, "ERROR: upload seek for %s: %v", sanitizeLogParam(filename), err)
				writeError(w, http.StatusInternalServerError, "Failed to validate upload")
				return
			}
			switch fileType {
			case models.JobTypeVEX:
				if _, err := vex.Parse(tmp, filename); err != nil {
					writeError(w, http.StatusBadRequest, "Invalid VEX content: "+err.Error())
					return
				}
			default: // sbom
				// We don't require a recognized format marker
				// (bomFormat/spdxVersion/predicateType) to be present — sbom.Parse
				// falls back to the SPDX parser for unrecognized shapes and handles
				// unknown input gracefully. We only need to catch content that isn't
				// a well-formed JSON document.
				//
				// Decode into json.RawMessage rather than a typed probe struct:
				// Decode reads exactly one JSON value and silently ignores anything
				// after it, and a bare `null` decodes successfully into any struct.
				// Both would let malformed payloads through with a 202 and defer the
				// failure to the worker — the exact outcome this check exists to
				// prevent. The trailing-data and object-shape checks below close that gap.
				dec := json.NewDecoder(tmp)
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					writeError(w, http.StatusBadRequest, "Invalid SBOM content: not valid JSON")
					return
				}
				// A second Decode must hit io.EOF, i.e. nothing but whitespace follows
				// the first document. Deliberately not dec.More(), which is
				// `peek() != ']' && peek() != '}'` — that catches `{...}{...}` and
				// `{...} junk`, but reports false for a trailing `]` or `}`, so
				// `{"spdxVersion":"x"}]` would slip through as a valid document.
				if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
					writeError(w, http.StatusBadRequest, "Invalid SBOM content: unexpected trailing data after the JSON document")
					return
				}
				// Every supported SBOM format (SPDX, CycloneDX, in-toto envelope) is
				// a JSON object at the top level. null / arrays / bare scalars are
				// syntactically valid JSON but can never be a parseable SBOM.
				if len(raw) == 0 || raw[0] != '{' {
					writeError(w, http.StatusBadRequest, "Invalid SBOM content: expected a JSON object at the top level")
					return
				}
			}
			// Ownership dimensions: query params override this instance's configured
			// defaults. Deliberately query params rather than headers, matching the
			// existing ?cluster= contract (#131) -- a pushing CI job names where the
			// artifact belongs, the server cannot infer it for an uploaded body the
			// way the watcher can from an object key.
			//
			// Workload identity (#458) identifies the running Kubernetes workload
			// when an SBOM is uploaded by a runtime scanner walking pods.
			// Accepted via query params or headers (query params take precedence).
			workloadKind := paramOrHeader(r, "workload_kind", "X-Workload-Kind", "Workload-Kind")
			workloadName := paramOrHeader(r, "workload_name", "X-Workload-Name", "Workload-Name")
			workloadUID := paramOrHeader(r, "workload_uid", "X-Workload-UID", "X-Workload-Uid", "Workload-UID")

			if workloadKind != "" {
				canonical := canonicalWorkloadKind(workloadKind)
				if canonical == "" {
					writeError(w, http.StatusBadRequest, "Invalid workload kind")
					return
				}
				workloadKind = canonical
			}
			if workloadUID != "" {
				if !isValidUUID(workloadUID) {
					writeError(w, http.StatusBadRequest, "Invalid workload UID")
					return
				}
			}

			cluster := queryOverride(r, "cluster", defaultCluster)
			namespace := queryOverride(r, "namespace", defaultNamespace)
			project := queryOverride(r, "project", defaultProject)
			if project == "" && workloadName != "" {
				project = workloadName
			}

			// Validate scope restrictions for named API keys (#456).
			var uploadedBy string
			if authKey != nil {
				uploadedBy = authKey.Name
				if err := authKey.Scope.CheckUpload(authKey.Name, uploadOrigin, cluster, namespace, project); err != nil {
					log.Printf("AUTH: upload forbidden for key %q from %s: %v", authKey.Name, clientIP(r), err)
					writeError(w, http.StatusForbidden, err.Error())
					return
				}
			}
			// ?parent= names the product this upload belongs to explicitly; it
			// outranks the mapping file and the automatic grouping signals.
			parent := queryOverride(r, "parent", cfg.Parent)
			// Tags are merged with the instance defaults rather than overriding
			// them, unlike the three above. A CI job labelling its artifact
			// "sandbox-applications" is adding a grouping, not contradicting an
			// instance-wide one — and because tags are many-to-many there is no
			// reason to make the two levels mutually exclusive.
			uploadTags := tagpkg.Merge(cfg.Tags, tagpkg.Parse(r.URL.Query().Get("tags")))

			// VEX→SBOM mapping (#350): ?sbom_id= scopes every statement in the
			// uploaded VEX document to one SBOM. Only meaningful for VEX uploads;
			// rejected otherwise so a typo cannot silently do nothing. Validated
			// as a UUID — an arbitrary string here would make the worker scope
			// statements to a nonexistent SBOM, hiding them from every view.
			targetSBOMID := strings.TrimSpace(r.URL.Query().Get("sbom_id"))
			if targetSBOMID != "" {
				if fileType != models.JobTypeVEX {
					writeError(w, http.StatusBadRequest, "?sbom_id= is only valid for VEX uploads")
					return
				}
				if _, err := uuid.Parse(targetSBOMID); err != nil {
					writeError(w, http.StatusBadRequest, "?sbom_id= must be a valid SBOM UUID")
					return
				}
			}

			// Authorize VEX target against key's scope (#456 review)
			if fileType == models.JobTypeVEX && authKey != nil && !authKey.Scope.IsUnscoped() {
				if targetSBOMID == "" {
					writeError(w, http.StatusBadRequest, "VEX uploads with a scoped API key require an explicit ?sbom_id= matching the key scope")
					return
				}
				targetSBOM, err := store.FindSBOMByID(r.Context(), targetSBOMID)
				if err != nil {
					log.Printf("ERROR: find target sbom %s: %v", sanitizeLogParam(targetSBOMID), err)
					writeError(w, http.StatusInternalServerError, "Failed to verify target SBOM")
					return
				}
				if targetSBOM == nil {
					writeError(w, http.StatusNotFound, "Target SBOM not found")
					return
				}
				if err := authKey.Scope.CheckUpload(authKey.Name, targetSBOM.Origin, targetSBOM.Cluster, targetSBOM.Namespace, targetSBOM.Project); err != nil {
					log.Printf("AUTH: VEX target SBOM forbidden for key %q: %v", authKey.Name, err)
					writeError(w, http.StatusForbidden, "Target SBOM is outside credential scope: "+err.Error())
					return
				}
			}

			if fileType == models.JobTypeVEX {
				if targetSBOMID != "" {
					exists, err = store.VEXTargetHashExists(r.Context(), hash, targetSBOMID)
					if err != nil {
						logRequestErrorf(r, "ERROR: VEX target hash check: %v", err)
						writeError(w, http.StatusInternalServerError, "Failed to check for duplicate VEX upload")
						return
					}
				}
				if exists {
					recordUploadMetric(deps.metrics, uploadOrigin, "duplicate", r.ContentLength)
					writeJSON(w, http.StatusOK, map[string]string{
						"status":      "duplicate",
						"sha256_hash": hash,
						"message":     "Content already ingested for this VEX target, skipping",
					})
					return
				}
			}

			// Source attribution (#332): headers rather than query params, matching
			// X-Filename — these describe the uploaded artifact itself, not where it
			// belongs. Rejected (not silently dropped) when malformed: the caller is
			// authenticated and can be told "no", and a bad value stored here sends
			// triage tooling to clone the wrong code fleet-wide.
			sourceRepoHdr := strings.TrimSpace(r.Header.Get("X-Source-Repo"))
			sourceRefHdr := strings.TrimSpace(r.Header.Get("X-Source-Ref"))
			if sourceRepoHdr != "" && !sourcerepo.IsValidRepoURL(sourceRepoHdr) {
				writeError(w, http.StatusBadRequest, "X-Source-Repo must be an http(s) repository URL without credentials")
				return
			}
			if sourceRefHdr != "" && !sourcerepo.IsValidRef(sourceRefHdr) {
				writeError(w, http.StatusBadRequest, "X-Source-Ref must be a git ref without whitespace (max 256 chars)")
				return
			}
			// Normalise the accepted value so the stored form is identical whether it
			// arrived via header or was extracted from a document.
			if sourceRepoHdr != "" {
				if norm, normRef := sourcerepo.Normalize(sourceRepoHdr); norm != "" {
					sourceRepoHdr = norm
					if sourceRefHdr == "" {
						sourceRefHdr = normRef
					}
				}
			}

			if cfg.DedupByImageDigest && imageDigest != "" {
				matchingOwner, err := store.FindImageByDigestOwner(r.Context(), imageDigest, imageRef, cluster, namespace, project, uploadOrigin, workloadKind, workloadName, workloadUID)
				if err != nil {
					logRequestErrorf(r, "ERROR: image dedup check: %v", err)
					writeError(w, http.StatusInternalServerError, "Failed to check for duplicate image")
					return
				}
				if matchingOwner != nil {
					recordUploadMetric(deps.metrics, uploadOrigin, "duplicate", r.ContentLength)
					writeJSON(w, http.StatusOK, map[string]any{
						"status":       "duplicate",
						"duplicate":    true,
						"sbom_id":      matchingOwner.SBOMID.String(),
						"image_digest": imageDigest,
						"message":      "Image digest already ingested for this ownership",
					})
					return
				}
				pendingJob, err := store.FindPendingImageJob(r.Context(), imageDigest, imageRef, cluster, namespace, project, uploadOrigin, workloadKind, workloadName, workloadUID)
				if err != nil {
					logRequestErrorf(r, "ERROR: pending image job lookup: %v", err)
					writeError(w, http.StatusInternalServerError, "Failed to check for a pending image upload")
					return
				}
				if pendingJob != nil {
					writeJSON(w, http.StatusAccepted, map[string]string{
						"status":       "pending",
						"job_id":       pendingJob.JobID.String(),
						"image_digest": imageDigest,
					})
					return
				}
				existingImage, err := store.FindImageByDigest(r.Context(), imageDigest)
				if err != nil {
					logRequestErrorf(r, "ERROR: image lookup for digest reuse: %v", err)
					writeError(w, http.StatusInternalServerError, "Failed to look up existing image")
					return
				}
				if existingImage == nil {
					if exists {
						existingImage, err = store.FindSBOMByHash(r.Context(), hash)
						if err != nil {
							logRequestErrorf(r, "ERROR: source SBOM lookup for image reuse: %v", err)
							writeError(w, http.StatusInternalServerError, "Failed to look up existing SBOM")
							return
						}
						if existingImage == nil {
							writeError(w, http.StatusConflict, "Identical SBOM content is already queued; retry the image upload after ingestion completes")
							return
						}
					}
				}
				if existingImage != nil {
					sbomID, err := store.CloneImageSBOM(r.Context(), *existingImage, imageDigest, imageDigest, imageRef, sourceRepoHdr, sourceRefHdr, cluster, namespace, project, parent, uploadOrigin, uploadedBy, uploadTags, workloadKind, workloadName, workloadUID)
					if err != nil {
						logRequestErrorf(r, "ERROR: clone image SBOM: %v", err)
						writeError(w, http.StatusInternalServerError, "Failed to reuse existing image SBOM")
						return
					}
					recordUploadMetric(deps.metrics, uploadOrigin, "reused", r.ContentLength)
					writeJSON(w, http.StatusOK, map[string]any{
						"status":       "reused",
						"duplicate":    false,
						"reused":       true,
						"sbom_id":      sbomID,
						"image_digest": imageDigest,
					})
					return
				}
			} else if fileType != models.JobTypeVEX {
				matchingOwner, err := store.FindSBOMByHashOwner(r.Context(), hash, cluster, namespace, project, uploadOrigin, workloadKind, workloadName, workloadUID)
				if err != nil {
					logRequestErrorf(r, "ERROR: upload hash check for %s: %v", sanitizeLogParam(filename), err)
					writeError(w, http.StatusInternalServerError, "Failed to check for duplicate upload")
					return
				}
				if matchingOwner != nil {
					recordUploadMetric(deps.metrics, uploadOrigin, "duplicate", r.ContentLength)
					writeJSON(w, http.StatusOK, map[string]string{
						"status":      "duplicate",
						"sha256_hash": hash,
						"sbom_id":     matchingOwner.SBOMID.String(),
						"message":     "Content already ingested, skipping",
					})
					return
				}
				pendingJob, err := store.FindPendingSBOMJob(r.Context(), hash, cluster, namespace, project, uploadOrigin, workloadKind, workloadName, workloadUID)
				if err != nil {
					logRequestErrorf(r, "ERROR: pending SBOM job lookup for %s: %v", sanitizeLogParam(filename), err)
					writeError(w, http.StatusInternalServerError, "Failed to check for a pending upload")
					return
				}
				if pendingJob != nil {
					writeJSON(w, http.StatusAccepted, map[string]string{
						"status":      "pending",
						"job_id":      pendingJob.JobID.String(),
						"sha256_hash": hash,
					})
					return
				}
				existingSBOM, err := store.FindSBOMByHash(r.Context(), hash)
				if err != nil {
					logRequestErrorf(r, "ERROR: source SBOM lookup for content reuse: %v", err)
					writeError(w, http.StatusInternalServerError, "Failed to look up existing SBOM")
					return
				}
				if existingSBOM != nil {
					sbomID, err := store.CloneImageSBOM(r.Context(), *existingSBOM, hash, imageDigest, imageRef, sourceRepoHdr, sourceRefHdr, cluster, namespace, project, parent, uploadOrigin, uploadedBy, uploadTags, workloadKind, workloadName, workloadUID)
					if err != nil {
						logRequestErrorf(r, "ERROR: clone SBOM by content hash: %v", err)
						writeError(w, http.StatusInternalServerError, "Failed to reuse existing SBOM")
						return
					}
					recordUploadMetric(deps.metrics, uploadOrigin, "reused", r.ContentLength)
					writeJSON(w, http.StatusOK, map[string]any{
						"status":      "reused",
						"duplicate":   false,
						"reused":      true,
						"sbom_id":     sbomID,
						"sha256_hash": hash,
					})
					return
				}
				if exists {
					writeError(w, http.StatusConflict, "Identical SBOM content is already queued; retry the upload after ingestion completes")
					return
				}
			}

			// Persist to whichever backend is active. Both paths only commit the
			// content to its final, discoverable location after hashing and
			// content validation succeed — the S3 PutObject / local os.Rename
			// below are the first point at which anything else could observe this
			// upload, so nothing ever sees a partial or invalid file/object.
			var sourceFile string
			if useS3Push {
				if _, err := tmp.Seek(0, io.SeekStart); err != nil {
					logRequestErrorf(r, "ERROR: upload seek for %s: %v", sanitizeLogParam(filename), err)
					writeError(w, http.StatusInternalServerError, "Failed to store upload")
					return
				}
				key := path.Join(pushBucket.Prefix, "pushed", uuid.New().String()+"-"+filename)
				if err := s3Store.PutObject(r.Context(), pushBucket.Name, key, tmp, n); err != nil {
					logRequestErrorf(r, "ERROR: upload S3 put %s/%s: %v", sanitizeLogParam(pushBucket.Name), sanitizeLogParam(key), err)
					writeError(w, http.StatusInternalServerError, "Failed to store upload")
					return
				}
				sourceFile = "s3://" + pushBucket.Name + "/" + key
			} else {
				relPath := filepath.Join("pushed", uuid.New().String()+"-"+filename)
				absPath := filepath.Join(cfg.SBOMDir, relPath)
				if err := tmp.Close(); err != nil {
					logRequestErrorf(r, "ERROR: upload close for %s: %v", sanitizeLogParam(relPath), err)
					writeError(w, http.StatusInternalServerError, "Failed to store upload")
					return
				}
				if err := os.Rename(tmpPath, absPath); err != nil {
					logRequestErrorf(r, "ERROR: upload rename %s -> %s: %v", sanitizeLogParam(tmpPath), sanitizeLogParam(relPath), err)
					writeError(w, http.StatusInternalServerError, "Failed to store upload")
					return
				}
				sourceFile = relPath
			}

			job := models.IngestionJob{
				CreatedAt:    time.Now(),
				JobID:        uuid.New(),
				SourceFile:   sourceFile,
				SHA256Hash:   hash,
				Status:       models.JobStatusPending,
				JobType:      fileType,
				Cluster:      cluster,
				Namespace:    namespace,
				Project:      project,
				WorkloadKind: workloadKind,
				WorkloadName: workloadName,
				WorkloadUID:  workloadUID,
				SourceRepo:   sourceRepoHdr,
				SourceRef:    sourceRefHdr,
				TargetSBOMID: targetSBOMID,
				Tags:         uploadTags,
				Parent:       parent,
				Origin:       uploadOrigin,
				ImageRef:     imageRef,
				ImageDigest:  imageDigest,
				UploadedBy:   uploadedBy,
			}
			// Single-row insert, deliberately: the API contract returns job_id
			// synchronously, so the row has to be durable before we respond — there
			// is nothing to batch it with. This is the one place that departs from
			// the project-wide "always batch inserts" rule; ingestion_queue is a
			// low-volume control table, not a hot analytics path. If push traffic
			// ever grows enough for the small-parts pressure to matter, enable
			// ClickHouse async_insert=1 with wait_for_async_insert=1 rather than
			// buffering job rows in the gateway.
			if err := store.EnqueueJobs(r.Context(), []models.IngestionJob{job}); err != nil {
				logRequestErrorf(r, "ERROR: upload enqueue for %s: %v", sanitizeLogParam(sourceFile), err)
				// Best-effort cleanup so a failed enqueue doesn't leave an orphaned
				// file/object behind. Deliberately not r.Context(): the request
				// context may already be cancelled (that can be *why* the enqueue
				// failed), which would cancel the cleanup too. Bounded by its own
				// timeout so a hung S3 endpoint can't pin this goroutine forever.
				if useS3Push {
					if _, key, parseErr := s3client.ParseURI(sourceFile); parseErr == nil {
						cleanupCtx, cancel := context.WithTimeout(context.Background(), uploadCleanupTimeout)
						_ = s3Store.RemoveObject(cleanupCtx, pushBucket.Name, key)
						cancel()
					}
				} else {
					_ = os.Remove(filepath.Join(cfg.SBOMDir, sourceFile))
				}
				writeError(w, http.StatusInternalServerError, "Failed to enqueue ingestion job")
				return
			}

			recordUploadMetric(deps.metrics, uploadOrigin, "accepted", r.ContentLength)
			log.Printf("Upload accepted: %s (job=%s, type=%s, cluster=%s, namespace=%s, project=%s, source=%s)",
				sanitizeLogParam(filename), job.JobID, fileType,
				sanitizeLogParam(cluster), sanitizeLogParam(namespace), sanitizeLogParam(project),
				sanitizeLogParam(sourceFile))

			respMap := map[string]string{
				"status":       "pending",
				"job_id":       job.JobID.String(),
				"sha256_hash":  hash,
				"job_type":     fileType,
				"cluster":      cluster,
				"namespace":    namespace,
				"project":      project,
				"parent":       parent,
				"origin":       uploadOrigin,
				"image_ref":    imageRef,
				"image_digest": imageDigest,
			}
			if uploadedBy != "" {
				respMap["uploaded_by"] = uploadedBy
			}
			if workloadKind != "" {
				respMap["workload_kind"] = workloadKind
			}
			if workloadName != "" {
				respMap["workload_name"] = workloadName
			}
			if workloadUID != "" {
				respMap["workload_uid"] = workloadUID
			}
			writeJSON(w, http.StatusAccepted, respMap)
		}

		imagePath := cfg.DedupByImageDigest && imageDigest != ""
		lock, lockKey := deps.imageDedupLock, imageDigest
		if !imagePath {
			if fileType == models.JobTypeVEX {
				process(w, r)
				return
			}
			// Serialise per content hash in-process so concurrent identical uploads
			// cannot both enqueue a job; cross-replica races are resolved by
			// deferring the later job in the parsing worker.
			lock = localHashLock
			lockKey = "sha256:" + hash
		}
		if lock == nil {
			writeError(w, http.StatusServiceUnavailable, "Image deduplication lock is unavailable")
			return
		}
		recorder := httptest.NewRecorder()
		lockErr := lock.WithKey(r.Context(), lockKey, func(ctx context.Context) error {
			process(recorder, r.WithContext(ctx))
			return nil
		})
		if lockErr != nil {
			logRequestErrorf(r, "ERROR: image deduplication lock: %v", lockErr)
			writeError(w, http.StatusServiceUnavailable, "Image deduplication is busy; retry the upload")
			return
		}
		for name, values := range recorder.Header() {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.WriteHeader(recorder.Code)
		if _, err := io.Copy(w, recorder.Body); err != nil {
			logRequestErrorf(r, "ERROR: write buffered image upload response: %v", err)
		}
	}
}

// serveLocalDownload streams a local SBOM file and sets Content-Type and
// Content-Disposition. Returns true if the file was found and served, or false
// on path containment or open errors.
func serveLocalDownload(w http.ResponseWriter, cfg *config.Config, sbomID, sourceFile string) bool {
	absPath, pathErr := cfg.LocalSBOMPath(sourceFile)
	if pathErr != nil {
		log.Printf("ERROR: sbom download invalid local path %s: %v", sanitizeLogParam(sourceFile), pathErr)
		return false
	}
	f, openErr := os.Open(absPath)
	if openErr != nil {
		log.Printf("ERROR: sbom download local open %s: %v", sanitizeLogParam(absPath), openErr)
		return false
	}
	defer f.Close()

	filename := filepath.Base(sourceFile)
	if filename == "." || filename == "/" || filename == "" {
		filename = sbomID + ".json"
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("ERROR: sbom download stream for %s: %v", sanitizeLogParam(sbomID), err)
	}
	return true
}

// storedDocumentQuerier abstracts stored document lookups for testing.
type storedDocumentQuerier interface {
	QueryStoredDocument(ctx context.Context, sbomID string) (*models.StoredDocument, error)
}

// serveStoredOriginal streams the captured original for sbomID if one exists
// and is readable. It returns true when a response has been written (success
// or a hard error such as a client disconnect mid-stream); false means the
// caller should fall back to the source file. Lookup and open errors are
// logged but never surfaced, so the fallback keeps working when the blob
// store is degraded.
func serveStoredOriginal(w http.ResponseWriter, r *http.Request, chClient storedDocumentQuerier, store docstore.Store, sbomID, sourceFile string) bool {
	doc, err := chClient.QueryStoredDocument(r.Context(), sbomID)
	if err != nil {
		if !errors.Is(err, clickhouse.ErrDocumentNotStored) {
			logRequestErrorf(r, "WARNING: stored-original lookup for %s: %v", sanitizeLogParam(sbomID), err)
		}
		return false
	}

	// Blobs are stored gzip-compressed. If the client accepts gzip we pass the
	// stored bytes through untouched (Content-Encoding: gzip) — no decompression
	// on the gateway, ~6–10x less to send, and browsers/curl --compressed decode
	// transparently. Otherwise the store decodes on the fly.
	passthrough := acceptsGzip(r)
	var (
		rc       io.ReadCloser
		encoding string
		err2     error
	)
	if passthrough {
		rc, encoding, err2 = store.GetEncoded(r.Context(), doc.StorageRef)
		if err2 == nil && encoding != docstore.EncodingGzip {
			passthrough = false // stored as identity; nothing to pass through
		}
	} else {
		rc, err2 = store.Get(r.Context(), doc.StorageRef)
	}
	if err2 != nil {
		logRequestErrorf(r, "WARNING: stored-original open for %s (%s): %v — falling back to source file", sanitizeLogParam(sbomID), sanitizeLogParam(doc.StorageRef), err2)
		return false
	}
	defer rc.Close()

	filename := filepath.Base(doc.SourceFile)
	if filename == "." || filename == "/" || filename == "" {
		filename = filepath.Base(sourceFile)
	}
	if filename == "." || filename == "/" || filename == "" {
		filename = sbomID + ".json"
	}

	contentType := doc.ContentType
	if contentType == "" {
		contentType = "application/json"
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	if passthrough {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")
		if doc.StoredSizeBytes > 0 {
			w.Header().Set("Content-Length", strconv.FormatUint(doc.StoredSizeBytes, 10))
		}
	} else if doc.SizeBytes > 0 {
		w.Header().Set("Content-Length", strconv.FormatUint(doc.SizeBytes, 10))
	}
	if doc.SHA256Hash != "" {
		// Integrity hint for clients; matches the sha256 the worker computed
		// over the decoded original bytes.
		w.Header().Set("ETag", "\""+doc.SHA256Hash+"\"")
		w.Header().Set("X-BOMHort-SHA256", doc.SHA256Hash)
	}
	w.Header().Set("X-BOMHort-Original", "true")
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, rc); err != nil {
		logRequestErrorf(r, "ERROR: stored-original stream for %s: %v", sanitizeLogParam(sbomID), err)
	}
	return true
}

// acceptsGzip reports whether the request advertises gzip in Accept-Encoding
// (ignoring an explicit q=0 opt-out).
func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		enc, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if enc != "gzip" && enc != "*" {
			continue
		}
		if q := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(params), "q=")); params != "" && (q == "0" || strings.HasPrefix(q, "0.0")) {
			return false
		}
		return true
	}
	return false
}

// firstTag reduces a normalised tag list to a single value for the ?tag=
// filter, which selects one grouping at a time.
//
// Parse is reused rather than trimming inline so a filter goes through exactly
// the same normalisation as ingestion -- otherwise "Sandbox-Applications"
// would fail to match rows stored as "sandbox-applications" and the UI would
// show an empty, unexplained result.
func firstTag(tags []string) string {
	if len(tags) == 0 {
		return ""
	}
	return tags[0]
}

// noticeFilename formats a safe filename for an attribution NOTICE download (#530).
func noticeFilename(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return "NOTICE.txt"
	}
	clean := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, target)
	clean = strings.Trim(clean, "-.")
	if clean == "" {
		return "NOTICE.txt"
	}
	return "NOTICE-" + clean + ".txt"
}

// evidenceStore is the slice of ClickHouse client needed by POST /api/v1/sboms/{id}/evidence.
type evidenceStore interface {
	sbomTargetFinder
	ApplyReachabilityEvidence(ctx context.Context, sbomID, tool, ref string, reportFindings []evidence.FindingEvidence) (*dto.ReachabilitySummary, error)
}

// evidenceHandler implements POST /api/v1/sboms/{id}/evidence (#535, #456).
func evidenceHandler(cfg *config.Config, store evidenceStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !cfg.AuthEnabled {
			log.Printf("AUTH: rejected evidence ingest from %s -- AUTH_ENABLED=false", clientIP(r))
			writeError(w, http.StatusForbidden, "Evidence ingest requires AUTH_ENABLED=true")
			return
		}
		sbomID := r.PathValue("id")
		if !isValidUUID(sbomID) {
			writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
			return
		}
		if !authorizeSBOMTarget(w, r, store, sbomID, "evidence ingest") {
			return
		}
		ref := r.URL.Query().Get("ref")
		if ref == "" {
			ref = r.Header.Get("X-Evidence-Ref")
		}
		r.Body = http.MaxBytesReader(w, r.Body, 10<<20)
		report, err := evidence.ParseGovulncheck(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		summary, err := store.ApplyReachabilityEvidence(r.Context(), sbomID, report.Tool, ref, report.Findings)
		if err != nil {
			if errors.Is(err, clickhouse.ErrSBOMNotFound) {
				writeError(w, http.StatusNotFound, "SBOM not found")
				return
			}
			log.Printf("ERROR: apply evidence for %s: %v", sanitizeLogParam(sbomID), err)
			writeError(w, http.StatusInternalServerError, "Failed to apply evidence")
			return
		}
		writeJSON(w, http.StatusOK, summary)
	}
}

// No cluster label: it comes from the request and would make cardinality client-controlled.
func recordUploadMetric(m *metrics.Metrics, origin, result string, contentLen int64) {
	if m == nil {
		return
	}
	if origin == "" {
		origin = "api"
	}
	m.UploadsTotal.WithLabelValues(origin, result).Inc()
	if contentLen > 0 {
		m.UploadBytesTotal.Add(float64(contentLen))
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func metricsMiddleware(m *metrics.Metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		status := strconv.Itoa(rec.status)
		m.HTTPRequestsTotal.WithLabelValues(route, r.Method, status).Inc()
		m.HTTPRequestDuration.WithLabelValues(route, r.Method, status).Observe(time.Since(start).Seconds())
	})
}

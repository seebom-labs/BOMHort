package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/claimlock"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
	"github.com/seebom-labs/bomhort/backend/internal/docstore"
	"github.com/seebom-labs/bomhort/backend/internal/evidence"
	gh "github.com/seebom-labs/bomhort/backend/internal/github"
	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/internal/metrics"
	"github.com/seebom-labs/bomhort/backend/internal/ociregistry"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/internal/privatevuln"
	"github.com/seebom-labs/bomhort/backend/internal/provenance"
	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
	s3client "github.com/seebom-labs/bomhort/backend/internal/s3"
	"github.com/seebom-labs/bomhort/backend/internal/sanitize"
	"github.com/seebom-labs/bomhort/backend/internal/sbom"
	"github.com/seebom-labs/bomhort/backend/internal/vex"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func main() {
	cryptoBackfill := flag.Bool("crypto-backfill", false, "backfill crypto assets in existing CycloneDX documents")
	cryptoReinspect := flag.Bool("crypto-reinspect", false, "also reinspect completed CycloneDX documents during crypto backfill")
	cryptoRepair := flag.Bool("crypto-repair", false, "repair historical crypto assets counted as software (offline only)")
	cryptoRepairJournal := flag.String("crypto-repair-journal", "", "persistent directory for offline repair recovery")
	cryptoRepairConfirm := flag.String("crypto-repair-confirm", "", "offline maintenance confirmation")
	flag.Parse()
	if *cryptoReinspect && !*cryptoBackfill {
		log.Fatal("-crypto-reinspect requires -crypto-backfill")
	}
	if *cryptoRepair && (*cryptoBackfill || *cryptoReinspect || *cryptoRepairJournal == "" ||
		*cryptoRepairConfirm != "BACKUP_VERIFIED_AND_SERVICES_STOPPED") {
		log.Fatal("-crypto-repair requires a persistent -crypto-repair-journal directory, -crypto-repair-confirm=BACKUP_VERIFIED_AND_SERVICES_STOPPED, and cannot be combined with backfill")
	}
	if !*cryptoRepair && (*cryptoRepairJournal != "" || *cryptoRepairConfirm != "") {
		log.Fatal("-crypto-repair-journal and -crypto-repair-confirm require -crypto-repair")
	}
	log.Println("BOMHort Parsing Worker starting...")

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	m := metrics.New()
	if cfg.MetricsPort > 0 {
		metricsAddr := ":" + strconv.Itoa(cfg.MetricsPort)
		log.Printf("Metrics server listening on %s", metricsAddr)
		go func() {
			if err := m.ListenAndServe(context.Background(), metricsAddr); err != nil {
				log.Printf("Metrics server failed: %v", err)
			}
		}()
	}

	chClient, err := clickhouse.NewClient(cfg)
	if err != nil {
		log.Fatalf("Failed to connect to ClickHouse: %v", err)
	}
	defer chClient.Close()
	chClient.SetMetrics(m)

	claimLocker, err := claimlock.New(cfg.WorkerID)
	if err != nil {
		log.Fatalf("Failed to initialize queue claim lock: %v", err)
	}

	osvClient := osv.NewClient()

	// Load license policy (permissive/copyleft lists) if available.
	if perm, copy, err := license.LoadPolicy(cfg.LicensePolicyFile); err == nil {
		log.Printf("Loaded license policy from %s (%d permissive, %d copyleft)", cfg.LicensePolicyFile, perm, copy)
	} else {
		log.Printf("Using default license policy (tried %s): %v", cfg.LicensePolicyFile, err)
	}
	// LICENSE_EXPRESSION_MODE wins over the policy file's expressionMode.
	// Applied after LoadPolicy on purpose: it must also take effect when the
	// file was missing and the built-in defaults are active.
	if cfg.LicenseExpressionMode != "" {
		mode, err := license.ParseExpressionMode(cfg.LicenseExpressionMode)
		if err != nil {
			log.Fatalf("Invalid LICENSE_EXPRESSION_MODE: %v", err)
		}
		license.SetExpressionMode(mode)
	}
	log.Printf("License expression mode: %s", license.GetExpressionMode())

	// Initialize GitHub license resolver for unknown licenses.
	var ghResolver *gh.Resolver
	if !cfg.SkipGitHubResolve {
		ghResolver = gh.NewResolver(cfg.GitHubToken)
		// Preload license cache from ClickHouse.
		if cached, err := chClient.QueryGitHubLicenseCache(context.Background()); err == nil && len(cached) > 0 {
			ghResolver.PreloadCache(cached)
			log.Printf("Preloaded %d GitHub license cache entries", len(cached))
		}
		// Preload repo metadata cache.
		if meta, err := chClient.QueryGitHubRepoMetadata(context.Background()); err == nil && len(meta) > 0 {
			ghResolver.PreloadMetadataCache(meta)
			log.Printf("Preloaded %d GitHub repo metadata entries", len(meta))
		}
		if cfg.GitHubToken != "" {
			log.Println("GitHub license resolver enabled (authenticated, 5000 req/h)")
		} else {
			log.Println("GitHub license resolver enabled (unauthenticated, 60 req/h)")
		}
	} else {
		log.Println("GitHub license resolver disabled (SKIP_GITHUB_RESOLVE=true)")
	}

	// Initialize package-registry license resolvers (npm, NuGet, deps.dev)
	// for licenses that are still unknown after the GitHub pass.
	registryResolvers := newRegistryResolvers(context.Background(), cfg, chClient, ghResolver)

	// Initialize S3 client if S3 buckets are configured.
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
		var err error
		s3c, err = s3client.NewClient(bucketConfigs)
		if err != nil {
			log.Printf("WARNING: Failed to create S3 client: %v (S3 jobs will fail)", err)
		} else {
			log.Printf("S3 client initialized for %d bucket(s): %s", len(cfg.S3Buckets), cfg.S3BucketNames())
		}
	}

	// Tier-2 fidelity capture (#256): blob store for the original SBOM bytes.
	// A nil store means capture is disabled (ORIGINAL_STORE_BACKEND=none or
	// nothing to auto-detect); a misconfigured store is fatal because silently
	// skipping capture would defeat the purpose of the feature.
	originals, err := docstore.FromConfig(cfg, s3c)
	if err != nil {
		log.Fatalf("Failed to initialize original document store: %v", err)
	}
	if originals == nil {
		log.Printf("Original document store disabled (ORIGINAL_STORE_BACKEND=%s) — SBOMs will not be retained byte-for-byte", cfg.OriginalStoreBackend)
	} else {
		if err := docstore.CheckWritable(originals); err != nil {
			log.Fatalf("Original document store is not usable: %v", err)
		}
		log.Printf("Original document store: backend=%s", originals.Backend())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if *cryptoRepair {
		if err := runCryptoRepair(ctx, chClient, cfg, s3c, originals, *cryptoRepairJournal); err != nil {
			log.Fatalf("Crypto repair failed: %v", err)
		}
		return
	}
	if *cryptoBackfill {
		if err := runCryptoBackfill(ctx, chClient, cfg, s3c, originals, *cryptoReinspect); err != nil {
			log.Fatalf("Crypto backfill failed: %v", err)
		}
		return
	}

	// License exceptions: a mounted file (ConfigMap) by default, or a remote
	// document (EXCEPTIONS_SOURCE). Kept current while the worker runs; a
	// change queues a recheck of the stored results.
	exceptions, err := license.WatchExceptions(rulesource.Options{
		Source: cfg.ExceptionsSource,
		Paths:  []string{cfg.ExceptionsFile, cfg.SBOMDir + "/license-exceptions.json"},
		Token:  cfg.ExceptionsSourceToken,
		S3:     objectGetter(s3c),
	})
	if err != nil {
		log.Fatalf("Invalid license exceptions source: %v", err)
	}
	if _, err := exceptions.Refresh(ctx); err != nil {
		// A worker that cannot read its rules would store results that the
		// next recheck has to undo — refuse to start instead, like a missing
		// ConfigMap does.
		log.Fatalf("Invalid license exceptions configuration: %v", err)
	}
	logExceptions(exceptions.Current())
	delay := recheckDelay(cfg.ExceptionsRefreshInterval, exceptions.Remote())
	if err := ensureLicenseRecheck(ctx, chClient, exceptions.Current().Digest, delay, time.Now()); err != nil {
		log.Printf("WARNING: could not check for a pending license recheck: %v", err)
	}
	go exceptions.Run(ctx, cfg.ExceptionsRefreshInterval, func(s rulesource.Snapshot[*license.ExceptionIndex]) {
		logExceptions(s)
		if err := ensureLicenseRecheck(ctx, chClient, s.Digest, delay, time.Now()); err != nil {
			log.Printf("ERROR: license exceptions changed, but the recheck could not be queued (retrying): %v", err)
		}
	})
	go func() {
		t := time.NewTicker(recheckPollInterval(cfg.ExceptionsRefreshInterval))
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if err := ensureLicenseRecheck(ctx, chClient, exceptions.Current().Digest, delay, time.Now()); err != nil && ctx.Err() == nil {
				log.Printf("ERROR: could not check for a pending license recheck: %v", err)
			}
		}
	}()

	// Private vulnerability advisories.
	privateVulns, err := privatevuln.Watch(rulesource.Options{
		Source: cfg.PrivateVulnerabilitiesSource,
		Paths:  []string{cfg.PrivateVulnerabilitiesFile, cfg.SBOMDir + "/private-vulnerabilities.json"},
		Token:  cfg.PrivateVulnerabilitiesSourceToken,
		S3:     objectGetter(s3c),
	})
	if err != nil {
		log.Fatalf("Invalid private vulnerabilities source: %v", err)
	}
	if _, err := privateVulns.Refresh(ctx); err != nil {
		log.Fatalf("Invalid private vulnerabilities configuration: %v", err)
	}
	go privateVulns.Run(ctx, cfg.PrivateVulnerabilitiesRefreshInterval, func(s rulesource.Snapshot[*privatevuln.Index]) {
		log.Printf("Private vulnerabilities reloaded from %s (%s)", s.Source, s.Digest[:12])
	})

	// Handle graceful shutdown.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-sigCh
		log.Printf("Received signal %v, shutting down...", sig)
		cancel()
	}()

	log.Printf("Worker %s polling for jobs (batch size: %d, skip_osv: %v)...", cfg.WorkerID, cfg.WorkerBatchSize, cfg.SkipOSV)

	// A worker that died mid-job (OOM, node loss) never wrote a final status;
	// its claims would stay 'processing' forever. Every worker sweeps on
	// start and then hourly. A job that legitimately runs this long is
	// deferred and redone, which is correct: without its sboms commit marker
	// the retry is not skipped, and the child rows are replaced by key.
	requeueStale := func() {
		if n, err := chClient.RequeueStaleJobs(ctx, staleClaimAfter); err != nil {
			log.Printf("WARNING: stale-claim sweep failed: %v", err)
		} else if n > 0 {
			log.Printf("Requeued %d jobs stuck in 'processing' for more than %s", n, staleClaimAfter)
		}
	}
	requeueStale()
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				requeueStale()
			}
		}
	}()

	// Main polling loop.
	var lastDepth time.Time
	for {
		select {
		case <-ctx.Done():
			log.Println("Worker shutting down.")
			return
		default:
		}

		// Queue depth scans the whole queue; refresh it at scrape cadence, not per claim.
		if m != nil && time.Since(lastDepth) >= 30*time.Second {
			lastDepth = time.Now()
			counts, err := chClient.QueryQueueDepth(ctx)
			if err != nil {
				log.Printf("WARN: queue depth for metrics: %v", err)
			} else {
				for _, st := range []string{"pending", "processing", "completed", "failed"} {
					m.IngestionQueueDepth.WithLabelValues(st).Set(float64(counts[st]))
				}
			}
		}

		jobs, err := chClient.ClaimJobs(ctx, cfg.WorkerID, cfg.WorkerBatchSize, claimLocker)
		if err != nil {
			log.Printf("ERROR: Failed to claim jobs: %v", err)
			time.Sleep(5 * time.Second)
			continue
		}

		if len(jobs) == 0 {
			// No work available, wait before polling again.
			time.Sleep(10 * time.Second)
			continue
		}

		log.Printf("Claimed %d jobs, processing...", len(jobs))

		// Status writes outlive a shutdown signal: a job left 'processing'
		// by a cancelled write is never claimed again.
		statusCtx := context.WithoutCancel(ctx)
		for _, job := range jobs {
			if err := processJob(ctx, cfg, chClient, osvClient, exceptions, privateVulns, ghResolver, registryResolvers, s3c, originals, m, job); err != nil {
				safeSource := sanitize.LogParamLimit(job.SourceFile, 0)
				safeErr := sanitize.LogParamLimit(err.Error(), 0)
				var deferErr *deferError
				if errors.As(err, &deferErr) {
					log.Printf("Deferred %s until %s: %s", safeSource, deferErr.until.Format(time.RFC3339), sanitize.LogParamLimit(deferErr.cause.Error(), 0))
					if dErr := chClient.DeferJob(statusCtx, job, deferErr.until, deferErr.Error()); dErr != nil {
						log.Printf("ERROR: Failed to defer job: %v", dErr)
					}
					continue
				}
				if ctx.Err() != nil {
					// Shutdown, not a bad document: hand the job back so the
					// next worker redoes it from the start.
					log.Printf("Shutdown interrupted %s, deferring: %s", safeSource, safeErr)
					if dErr := chClient.DeferJob(statusCtx, job, time.Now(), "shutdown"); dErr != nil {
						log.Printf("ERROR: Failed to defer job: %v", dErr)
					}
					continue
				}
				log.Printf("ERROR: Failed to process %s: %s", safeSource, safeErr)
				if failErr := chClient.FailJob(statusCtx, job, err.Error()); failErr != nil {
					log.Printf("ERROR: Failed to mark job as failed: %v", failErr)
				}
				continue
			}

			if err := chClient.CompleteJob(statusCtx, job); err != nil {
				log.Printf("ERROR: Failed to mark job as done: %v", err)
			} else {
				log.Printf("Completed: %s", sanitize.LogParamLimit(job.SourceFile, 0))
			}
		}
	}
}

func processJob(ctx context.Context, cfg *config.Config, chClient *clickhouse.Client, osvClient *osv.Client, rules *license.ExceptionsWatcher, pvtWatcher *privatevuln.Watcher, ghResolver *gh.Resolver, registryResolvers []registryResolver, s3c *s3client.Client, originals docstore.Store, m *metrics.Metrics, job models.IngestionJob) error {
	// Determine how to open the file: S3 URI or local path.
	openFile := func() (io.ReadCloser, error) {
		if strings.HasPrefix(job.SourceFile, "s3://") {
			if s3c == nil {
				return nil, fmt.Errorf("S3 client not configured but job source is %s", job.SourceFile)
			}
			bucket, key, err := s3client.ParseURI(job.SourceFile)
			if err != nil {
				return nil, err
			}
			return s3c.GetObject(ctx, bucket, key)
		}
		// Local file.
		absPath, err := resolveLocalJobPath(cfg, job.SourceFile)
		if err != nil {
			return nil, err
		}
		return os.Open(absPath)
	}

	// Branch on job type.
	switch job.JobType {
	case models.JobTypeVEX:
		return processVEXJob(ctx, cfg, chClient, openFile, job)
	case models.JobTypeLicenseRecheck:
		return runLicenseRecheckJob(ctx, chClient, job, rules.Current(), recheckPollInterval(cfg.ExceptionsRefreshInterval))
	}

	// Read at check time, not now: a job that runs long still applies the
	// rules current when its results are written.
	exceptions := func() *license.ExceptionIndex { return rules.Current().Value }
	privateVulns := func() *privatevuln.Index {
		if pvtWatcher == nil {
			return nil
		}
		return pvtWatcher.Current().Value
	}

	return processSBOMJob(ctx, cfg, chClient, osvClient, exceptions, privateVulns, ghResolver, registryResolvers, openFile, originals, m, job)
}

// maxDocumentBytes returns the maximum byte limit for worker document processing.
// Returns 0 if no limit is configured.
func maxDocumentBytes(cfg *config.Config) int64 {
	if cfg == nil || cfg.MaxDocumentSizeMB <= 0 {
		return 0
	}
	return int64(cfg.MaxDocumentSizeMB) * 1024 * 1024
}

// readBounded reads from rc up to maxBytes. If maxBytes > 0 and the stream exceeds
// maxBytes, it returns an error.
func readBounded(rc io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return io.ReadAll(rc)
	}
	lr := io.LimitReader(rc, maxBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("document exceeds maximum allowed size of %d MB", maxBytes/(1024*1024))
	}
	return data, nil
}

func processVEXJob(ctx context.Context, cfg *config.Config, chClient *clickhouse.Client, openFile func() (io.ReadCloser, error), job models.IngestionJob) error {
	rc, err := openFile()
	if err != nil {
		return fmt.Errorf("failed to open VEX source %s: %w", job.SourceFile, err)
	}
	defer rc.Close()

	raw, err := readBounded(rc, maxDocumentBytes(cfg))
	if err != nil {
		return fmt.Errorf("failed to read VEX source %s: %w", job.SourceFile, err)
	}

	result, err := vex.Parse(bytes.NewReader(raw), job.SourceFile)
	if err != nil {
		return err
	}

	safeDocID := sanitize.LogParamLimit(result.DocumentID, 0)
	log.Printf("  Parsed VEX %s: %d statements (doc: %s)",
		sanitize.LogParamLimit(job.SourceFile, 0), len(result.Statements), safeDocID)

	// Idempotency guard with a rescue path: a fully scoped document is
	// skipped, but one that still has unscoped statements is re-processed -
	// the SBOM its product names may have been ingested since. Without
	// this, a VEX file that arrived before its SBOM was skipped as
	// "already ingested" on every later encounter and stayed inert forever.
	// Explicit mappings reprocess with target-specific IDs: a document scoped
	// to another SBOM does not prove this target has its statements.
	replacing := false
	exists, err := chClient.VEXDocumentExists(ctx, result.DocumentID)
	if err != nil {
		return err
	}
	if exists && job.TargetSBOMID == "" {
		unscoped, err := chClient.VEXDocumentUnscopedCount(ctx, result.DocumentID)
		if err != nil {
			return err
		}
		if unscoped == 0 {
			log.Printf("  Skipping VEX %s (already ingested and fully scoped, doc: %s)", sanitize.LogParamLimit(job.SourceFile, 0), safeDocID)
			return nil
		}
		log.Printf("  Re-processing VEX %s: %d unscoped statement(s) may resolve now (doc: %s)",
			sanitize.LogParamLimit(job.SourceFile, 0), unscoped, safeDocID)
		replacing = true
	}

	// The VEX parser only sees the document, not the job, so the ownership
	// dimensions have to be stamped on here. This also fixes cluster, which
	// was silently left empty on every VEX row before #138/#57.
	ownershipOf(job).applyVEXStatements(result.Statements)

	// Scope each statement to every matching SBOM copy whose product it
	// describes (#350, #637): explicit ?sbom_id= mapping first, then
	// product-@id resolution across all copies, global fallback with a warning.
	result.Statements = scopeVEXStatements(ctx, chClient, job, result.Statements)
	reachabilityStatements := result.Statements
	if exists && job.TargetSBOMID != "" && len(result.Statements) > 0 {
		existing, err := chClient.QueryVEXDocumentStatementsForTarget(ctx, result.DocumentID, job.TargetSBOMID)
		if err != nil {
			return err
		}
		result.Statements = withoutExistingVEXStatements(result.Statements, existing)
		reachabilityStatements = append(existing, result.Statements...)
	}

	// Replace before insert: vex_ids are deterministic, but product_purl is
	// part of the ORDER BY key and changes when a product-wide statement
	// resolves ('*'), so the old unscoped rows would linger otherwise.
	if replacing {
		if err := chClient.DeleteVEXDocument(ctx, result.DocumentID); err != nil {
			return err
		}
	}

	if len(result.Statements) > 0 {
		if err := chClient.InsertVEXStatements(ctx, result.Statements); err != nil {
			return err
		}
	}
	applyVEXReachabilityStatements(ctx, chClient, reachabilityStatements)

	return nil
}

type vexReachabilityBatchApplier interface {
	ApplyVEXReachabilityBatch(ctx context.Context, sbomIDs []string, vulnID, purl, reachability, tooling, ref string, at time.Time) error
}

func applyVEXReachabilityStatements(ctx context.Context, applier vexReachabilityBatchApplier, stmts []models.VEXStatement) {
	type reachabilityKey struct {
		vulnID    string
		purl      string
		status    string
		tooling   string
		docID     string
		hasTime   bool
		timestamp int64
	}
	var order []reachabilityKey
	grouped := make(map[reachabilityKey][]string)
	times := make(map[reachabilityKey]time.Time)

	for _, stmt := range stmts {
		if stmt.SBOMID == "" {
			continue
		}
		status, ok := evidence.IsReachabilityVEX(stmt)
		if !ok {
			continue
		}
		key := reachabilityKey{
			vulnID:  stmt.VulnID,
			purl:    stmt.ProductPURL,
			status:  status,
			tooling: stmt.Tooling,
			docID:   stmt.DocumentID,
		}
		if !stmt.VEXTimestamp.IsZero() {
			key.hasTime = true
			key.timestamp = stmt.VEXTimestamp.UnixNano()
		}
		if _, exists := grouped[key]; !exists {
			order = append(order, key)
			times[key] = stmt.VEXTimestamp
		}
		grouped[key] = append(grouped[key], stmt.SBOMID)
	}

	for _, key := range order {
		ids := grouped[key]
		if err := applier.ApplyVEXReachabilityBatch(ctx, ids, key.vulnID, key.purl, key.status, key.tooling, key.docID, times[key]); err != nil {
			log.Printf("  WARNING: failed to apply VEX reachability evidence for %d sbom(s): %v", len(ids), err)
		}
	}
}

// excludeIndices returns copies of the parallel names/licenses slices without the
// entries at the given indices. With no indices to skip, the inputs are returned as-is.
func excludeIndices(names, licenses []string, skip []uint32) ([]string, []string) {
	if len(skip) == 0 {
		return names, licenses
	}
	skipSet := make(map[uint32]bool, len(skip))
	for _, i := range skip {
		skipSet[i] = true
	}
	outNames := make([]string, 0, len(names))
	outLics := make([]string, 0, len(licenses))
	for i := range names {
		if skipSet[uint32(i)] {
			continue
		}
		outNames = append(outNames, names[i])
		if i < len(licenses) {
			outLics = append(outLics, licenses[i])
		} else {
			outLics = append(outLics, "")
		}
	}
	return outNames, outLics
}

func processSBOMJob(ctx context.Context, cfg *config.Config, chClient *clickhouse.Client, osvClient *osv.Client, exceptions func() *license.ExceptionIndex, privateVulns func() *privatevuln.Index, ghResolver *gh.Resolver, registryResolvers []registryResolver, openFile func() (io.ReadCloser, error), originals docstore.Store, m *metrics.Metrics, job models.IngestionJob) error {
	return processSBOMJobWithStore(ctx, cfg, chClient, chClient, osvClient, exceptions, privateVulns, ghResolver, registryResolvers, openFile, originals, m, job)
}

func processSBOMJobWithStore(ctx context.Context, cfg *config.Config, store sbomJobStore, rawClient *clickhouse.Client, osvClient *osv.Client, exceptions func() *license.ExceptionIndex, privateVulns func() *privatevuln.Index, ghResolver *gh.Resolver, registryResolvers []registryResolver, openFile func() (io.ReadCloser, error), originals docstore.Store, m *metrics.Metrics, job models.IngestionJob) error {
	// Fast-path deferral check: if the queue already carries the content hash
	// and an earlier active SBOM job owns establishing the base row, defer before
	// reading and re-parsing the document on every retry.
	if err := deferIfWaitingForEarlierBase(ctx, store, job); err != nil {
		return err
	}

	// 1. Read the whole document once. The bytes are needed twice — for the
	// parser and for the Tier-2 original capture (#256) — and sbom.Parse reads
	// everything into memory anyway.
	rc, err := openFile()
	if err != nil {
		return fmt.Errorf("failed to open SBOM source %s: %w", job.SourceFile, err)
	}
	raw, err := readBounded(rc, maxDocumentBytes(cfg))
	rc.Close()
	if err != nil {
		return fmt.Errorf("failed to read SBOM source %s: %w", job.SourceFile, err)
	}

	parseStart := time.Now()
	payload, dssePred, _, isDSSE := ociregistry.UnwrapDSSE(raw)
	sbomInput := ociregistry.ExtractPredicate(payload)
	result, err := sbom.Parse(bytes.NewReader(sbomInput), job.SourceFile, job.SHA256Hash)
	if m != nil {
		if err != nil {
			m.ParseFailuresTotal.WithLabelValues("parse_error").Inc()
		} else {
			m.ParseDuration.WithLabelValues().Observe(time.Since(parseStart).Seconds())
			m.LastSuccessfulParseTS.SetToCurrentTime()
		}
	}
	if err != nil {
		return err
	}
	if dssePred != "" && result.SBOM.AttestationPredicate == "" {
		result.SBOM.AttestationPredicate = dssePred
	}
	if isDSSE && cfg.AttestationPublicKey != "" {
		if pubKey := loadAttestationKey(cfg.AttestationPublicKey); len(pubKey) > 0 {
			result.SBOM.AttestationVerified = ociregistry.VerifyDSSE(raw, pubKey, job.ImageDigest)
		}
	}

	log.Printf("  Parsed %s: %d packages, %d relationships",
		sanitize.LogParamLimit(job.SourceFile, 0),
		len(result.Packages.PackageNames),
		len(result.Packages.RelSourceIndices))

	own := resolveSBOMOwnership(job, raw)

	// 1b. Skip if this ownership already ingested the same SBOM content hash.
	// If another ownership holds the base hash UUID (e.g. concurrent gateways
	// without a shared cluster lock), derive this owner's deterministic clone ID
	// instead of silently dropping the second upload.
	skip, cloneVEXFrom, err := prepareSBOMTarget(ctx, store, job, own, result, cfg.DedupByImageDigest)
	if err != nil {
		return err
	}
	if skip {
		log.Printf("  Skipping %s (already ingested, sbom_id=%s)", sanitize.LogParamLimit(job.SourceFile, 0), result.SBOM.SBOMID)
		return nil
	}

	// 1c. Tier-2 fidelity capture (#256): persist the original bytes BEFORE any
	// ClickHouse row is written. If the blob store is unavailable the job fails
	// here; once the watcher re-enqueues the file the retry starts clean.
	if originals != nil && rawClient != nil {
		if err := captureOriginal(ctx, rawClient, originals, job, own, raw, &result.SBOM); err != nil {
			return err
		}
	}

	// Load optional SLSA builder id sidecar if present on local disk.
	if result.SBOM.BuilderID == "" && !strings.HasPrefix(job.SourceFile, "s3://") {
		if p, err := resolveLocalJobPath(cfg, job.SourceFile+".builder"); err == nil {
			if b, err := os.ReadFile(p); err == nil {
				result.SBOM.BuilderID = strings.TrimSpace(string(b))
			}
		}
	}

	// 2.–2d. Resolve unknown licenses (GitHub, then package registries),
	// normalise free-text spellings and record each package's license source
	// BEFORE inserting into ClickHouse, so sbom_packages.package_licenses holds
	// the resolved values. See resolvePackageLicenses.
	var ghLookup githubLookup
	archived := 0
	if ghResolver != nil {
		ghLookup = func(ctx context.Context, purl string) (string, error) {
			meta, err := ghResolver.ResolveWithMetadataErr(ctx, purl)
			if err != nil {
				return "", err
			}
			if meta == nil {
				return "", nil
			}
			if meta.Archived {
				archived++
			}
			return meta.SPDXID, nil
		}
	}
	sources, resolvedBy, err := resolvePackageLicenses(ctx, ghLookup, registryResolvers,
		result.Packages.PackagePURLs, result.Packages.PackageLicenses, result.Packages.RootIndices, cfg.PrivatePackagePrefixes)
	if err != nil {
		if errors.Is(err, gh.ErrRateLimited) {
			// Not a failure of this SBOM: GitHub will answer later. Put the
			// job back instead of resolving from a worse source (see docs
			// "License Resolution", D15).
			return &deferError{until: ghResolver.RateLimitResetAt(), cause: err}
		}
		return err
	}
	result.Packages.PackageLicenseSources = sources
	result.Packages.LicenseDiscrepancy = detectLicenseDiscrepancies(ctx, registryResolvers,
		result.Packages.PackagePURLs, result.Packages.PackageLicenses)
	for name, n := range resolvedBy {
		if n > 0 {
			log.Printf("  Resolved %d unknown licenses via %s", n, name)
		}
	}
	if archived > 0 {
		log.Printf("  ⚠️  Found %d packages using ARCHIVED GitHub repos", archived)
	}
	if ghResolver != nil && rawClient != nil {
		if entries := ghResolver.CacheEntries(); len(entries) > 0 {
			_ = rawClient.InsertGitHubLicenseCache(ctx, entries)
		}
		if metaEntries := ghResolver.MetadataCacheEntries(); len(metaEntries) > 0 {
			_ = rawClient.InsertGitHubRepoMetadata(ctx, metaEntries)
		}
	}
	if rawClient != nil && len(registryResolvers) > 0 {
		persistRegistryCaches(ctx, rawClient, registryResolvers)
	}

	// 3. Every row written from here on carries the job's ownership
	// dimensions (#131 cluster, #138 namespace, #57 project). The sboms row
	// itself is written last (step 6b) as the commit marker: a job that
	// dies between the inserts is retried instead of being skipped by the
	// SBOMExists guard (#482). The child tables are ReplacingMergeTree keyed
	// by sbom_id, so the retry's rows supersede the partial ones.
	own.applySBOM(&result.SBOM)
	applySourceOverride(&result.SBOM, job)
	if job.ImageDigest != "" {
		result.SBOM.ImageRef, result.SBOM.ImageDigest = job.ImageRef, job.ImageDigest
	}

	// 4. Insert package arrays (with resolved licenses).
	own.applyPackages(&result.Packages)
	result.Packages.ImageDigest = result.SBOM.ImageDigest
	if err := store.InsertSBOMPackages(ctx, &result.Packages); err != nil {
		return err
	}
	if result.CryptoInspected {
		if err := store.InsertCrypto(ctx, result.SBOM.SBOMID, result.SBOM.IngestedAt, result.SBOM.Cluster, result.SBOM.Namespace, result.SBOM.Project, result.CryptoAssets, result.CryptoEvidence); err != nil {
			return err
		}
	}

	// 5. Evaluate OSV (unless SKIP_OSV=true) and private vulnerability advisories.
	var purls []string
	for _, purl := range result.Packages.PackagePURLs {
		if purl != "" {
			purls = append(purls, purl)
		}
	}

	var matcher *advisory.Matcher
	if !cfg.SkipOSV && rawClient != nil {
		matcher = advisory.NewMatcher(cfg.AdvisorySources, rawClient)
	} else if cfg.SkipOSV {
		log.Printf("  SKIP_OSV=true, skipping OSV scan for %s (%d PURLs)", sanitize.LogParamLimit(job.SourceFile, 0), len(result.Packages.PackagePURLs))
	}
	findings, err := evaluateWorkerVulnerabilities(ctx, cfg.SkipOSV, osvClient, matcher, privateVulns, purls)
	if m != nil && !cfg.SkipOSV && len(purls) > 0 {
		if err != nil {
			m.OSVRequestsTotal.WithLabelValues("error").Inc()
		} else {
			m.OSVRequestsTotal.WithLabelValues("success").Inc()
		}
	}
	if err != nil {
		return err
	}
	var vulns []models.Vulnerability
	var feedVEX []models.VEXStatement
	for _, f := range findings {
		v := f.Vulnerability(result.SBOM.SBOMID, job.SourceFile,
			depgraph.MinDepthForPURL(result.Packages.PackagePURLs, result.Packages.PackageDepths, f.PURL))
		own.applyVulnerability(&v)
		v.ImageDigest = result.SBOM.ImageDigest
		vulns = append(vulns, v)
		if st, ok := f.NotAffectedStatement(v); ok {
			feedVEX = append(feedVEX, st)
		}
	}
	if len(vulns) > 0 {
		log.Printf("  Found %d vulnerabilities in %s", len(vulns), sanitize.LogParamLimit(job.SourceFile, 0))
		if err := store.InsertVulnerabilities(ctx, vulns); err != nil {
			return err
		}
	}
	if len(feedVEX) > 0 {
		log.Printf("  %d findings marked not_affected by an advisory feed", len(feedVEX))
		if err := store.InsertVEXStatements(ctx, feedVEX); err != nil {
			return err
		}
	}

	// 6. License compliance check (uses the already-resolved licenses).
	// The described root (the product itself) and the project's own workspace
	// packages are not dependencies and must not show up in the license
	// breakdown, e.g. as NOASSERTION findings.
	licNames, licLicenses := excludeIndices(result.Packages.PackageNames, result.Packages.PackageLicenses, licenseCheckSkips(result.Packages.RootIndices, result.Packages.PackagePURLs))
	// Read the rules here, not at job start: a long job must not store
	// results against rules that a recheck has already moved past.
	var excIdx *license.ExceptionIndex
	if exceptions != nil {
		excIdx = exceptions()
	}
	licResults := license.CheckWithExceptions(licNames, licLicenses, excIdx, result.SBOM.DocumentName)
	if len(licResults) > 0 {
		licModels := make([]models.LicenseCompliance, len(licResults))
		for i, lr := range licResults {
			nonCompliant := lr.NonCompliantPackages
			if nonCompliant == nil {
				nonCompliant = []string{}
			}
			exempted := lr.ExemptedPackages
			if exempted == nil {
				exempted = []string{}
			}
			licModels[i] = models.LicenseCompliance{
				CheckedAt:            time.Now(),
				SBOMID:               result.SBOM.SBOMID,
				SourceFile:           job.SourceFile,
				LicenseID:            lr.LicenseID,
				Category:             string(lr.Category),
				PackageCount:         lr.PackageCount,
				NonCompliantPackages: nonCompliant,
				ExemptedPackages:     exempted,
				ExemptionReason:      lr.ExemptionReason,
			}
			own.applyLicenseCompliance(&licModels[i])
		}
		if err := store.InsertLicenseCompliance(ctx, licModels); err != nil {
			return err
		}
	}

	if err := cloneScopedVEXIfNeeded(ctx, store, cloneVEXFrom, result.SBOM.SBOMID, own); err != nil {
		return err
	}

	// 6b. Commit marker: the SBOM becomes visible.
	if err := store.InsertSBOM(ctx, &result.SBOM); err != nil {
		return err
	}

	// 7. Rescue VEX statements that arrived before this SBOM (#350): their
	// product @id failed to resolve at their own ingest and they have been
	// suppressing nothing since. Now that a new resolution target exists,
	// retry them. Best effort by design - the SBOM is fully ingested at
	// this point and VEX bookkeeping must not fail the job.
	rescueUnscopedVEX(ctx, store, job.SourceFile)

	return nil
}

type sbomJobStore interface {
	sbomDedupStore
	vexStatementCopier
	vexRescuer
	InsertSBOMPackages(ctx context.Context, p *models.SBOMPackages) error
	InsertCrypto(ctx context.Context, sbomID uuid.UUID, ingestedAt time.Time, cluster, namespace, project string, assets []cbom.Asset, ev ...cbom.Evidence) error
	InsertVulnerabilities(ctx context.Context, vulns []models.Vulnerability) error
	InsertLicenseCompliance(ctx context.Context, records []models.LicenseCompliance) error
	InsertSBOM(ctx context.Context, s *models.SBOM) error
}

type sbomDedupStore interface {
	FindSBOMByHashOwner(ctx context.Context, hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*clickhouse.ImageSBOMRef, error)
	SBOMExists(ctx context.Context, sbomID interface{}) (bool, error)
	FindEarlierActiveSBOMJob(ctx context.Context, hash string, job models.IngestionJob) (*models.IngestionJob, error)
}

type vexStatementCopier interface {
	CloneUploadedScopedVEX(ctx context.Context, sourceID, targetID uuid.UUID, cluster, namespace, project string) error
}

func cloneScopedVEXIfNeeded(ctx context.Context, copier vexStatementCopier, sourceID, targetID uuid.UUID, own ownership) error {
	if sourceID == uuid.Nil {
		return nil
	}
	return copier.CloneUploadedScopedVEX(ctx, sourceID, targetID, own.cluster, own.namespace, own.project)
}

func deferIfWaitingForEarlierBase(ctx context.Context, store sbomDedupStore, job models.IngestionJob) error {
	if job.SHA256Hash == "" {
		return nil
	}
	baseID := uuid.NewSHA1(uuid.NameSpaceDNS, []byte(job.SHA256Hash))
	baseExists, err := store.SBOMExists(ctx, baseID)
	if err != nil {
		return err
	}
	if baseExists {
		return nil
	}
	return deferIfEarlierActiveSBOM(ctx, store, job.SHA256Hash, job)
}

func deferIfEarlierActiveSBOM(ctx context.Context, store sbomDedupStore, queueHash string, job models.IngestionJob) error {
	if queueHash == "" {
		return nil
	}
	earlier, err := store.FindEarlierActiveSBOMJob(ctx, queueHash, job)
	if err != nil {
		return err
	}
	if earlier != nil {
		return &deferError{
			until: time.Now().Add(5 * time.Second),
			cause: fmt.Errorf("waiting for earlier job %s with matching content hash", earlier.JobID),
		}
	}
	return nil
}

func prepareSBOMTarget(ctx context.Context, store sbomDedupStore, job models.IngestionJob, own ownership, result *sbom.ParseResult, dedupByImageDigest bool) (bool, uuid.UUID, error) {
	contentHash := result.SBOM.SHA256Hash
	if contentHash == "" {
		contentHash = job.SHA256Hash
	}
	if contentHash != "" {
		existingOwner, err := store.FindSBOMByHashOwner(ctx, contentHash, own.cluster, own.namespace, own.project, own.origin, own.workloadKind, own.workloadName, own.workloadUID)
		if err != nil {
			return false, uuid.Nil, err
		}
		if existingOwner != nil {
			result.SBOM.SBOMID = existingOwner.SBOMID
			return true, uuid.Nil, nil
		}
	}

	baseID := result.SBOM.SBOMID
	baseExists, err := store.SBOMExists(ctx, baseID)
	if err != nil {
		return false, uuid.Nil, err
	}
	if !baseExists {
		queueHash := job.SHA256Hash
		if queueHash == "" {
			queueHash = contentHash
		}
		if err := deferIfEarlierActiveSBOM(ctx, store, queueHash, job); err != nil {
			return false, uuid.Nil, err
		}
		return false, uuid.Nil, nil
	}

	contentKey := contentHash
	if dedupByImageDigest && job.ImageDigest != "" {
		contentKey = job.ImageDigest
	}
	if contentKey == "" {
		contentKey = baseID.String()
	}
	imageRef := job.ImageRef
	if imageRef == "" {
		imageRef = result.SBOM.ImageRef
	}
	targetID, err := clickhouse.DeterministicCloneID(contentKey, imageRef, own.cluster, own.namespace, own.project, own.origin, own.workloadKind, own.workloadName, own.workloadUID)
	if err != nil {
		return false, uuid.Nil, err
	}
	targetExists, err := store.SBOMExists(ctx, targetID)
	if err != nil {
		return false, uuid.Nil, err
	}
	if targetExists {
		result.SBOM.SBOMID = targetID
		return true, uuid.Nil, nil
	}
	result.SBOM.SBOMID = targetID
	result.Packages.SBOMID = targetID
	return false, baseID, nil
}

// resolveSBOMOwnership derives SBOM ownership dimensions from the job and
// producer identifiers embedded in the document.
func resolveSBOMOwnership(job models.IngestionJob, raw []byte) ownership {
	return ownershipOf(job).withProducerIdentifiers(provenance.Extract(raw))
}

// captureOriginal stores the raw document bytes in the blob store and records
// the reference in document_store. The sha256 is computed here rather than
// taken from the job because S3-discovered jobs carry the bucket ETag, which
// is not a sha256.
//
// Blobs are gzip-compressed by the store; sha256/size describe the original
// bytes, StoredSizeBytes what the object occupies on disk.
func captureOriginal(ctx context.Context, chClient *clickhouse.Client, store docstore.Store, job models.IngestionJob, own ownership, raw []byte, meta *models.SBOM) error {
	// Remember a previous capture (re-ingest of the same sbom_id) so its blob
	// can be removed once the new one is safely written and recorded — the
	// ReplacingMergeTree row is superseded, but the object would otherwise
	// linger as an orphan and silently eat storage.
	var previous *models.StoredDocument
	if prev, err := chClient.QueryStoredDocument(ctx, meta.SBOMID.String()); err == nil {
		previous = prev
	} else if !errors.Is(err, clickhouse.ErrDocumentNotStored) {
		log.Printf("  WARNING: previous-original lookup for %s failed (orphan cleanup skipped): %v", meta.SBOMID, err)
	}

	res, err := store.Put(ctx, docstore.Key(meta.SBOMID.String(), job.SourceFile), raw)
	if err != nil {
		return fmt.Errorf("failed to store original for %s: %w", job.SourceFile, err)
	}

	doc := &models.StoredDocument{
		StoredAt:        time.Now(),
		SBOMID:          meta.SBOMID,
		SourceFile:      job.SourceFile,
		StorageBackend:  store.Backend(),
		StorageRef:      res.Ref,
		SHA256Hash:      docstore.SHA256Hex(raw),
		SizeBytes:       uint64(len(raw)),
		ContentType:     "application/json",
		ContentEncoding: res.Encoding,
		StoredSizeBytes: res.StoredBytes,
	}
	own.applyStoredDocument(doc)

	if err := chClient.InsertStoredDocument(ctx, doc); err != nil {
		return fmt.Errorf("failed to record original for %s: %w", job.SourceFile, err)
	}
	log.Printf("  Stored original (%d bytes → %d stored, %s, %s) at %s", len(raw), res.StoredBytes, res.Encoding, store.Backend(), res.Ref)

	// Best effort: the new capture is durable, so losing the old blob is the
	// desired outcome and a failure here must not fail the job.
	if previous != nil && previous.StorageRef != res.Ref && previous.StorageBackend == store.Backend() {
		if err := store.Delete(ctx, previous.StorageRef); err != nil {
			log.Printf("  WARNING: could not remove superseded original %s: %v", previous.StorageRef, err)
		} else {
			log.Printf("  Removed superseded original %s", previous.StorageRef)
		}
	}
	return nil
}

func resolveLocalJobPath(cfg *config.Config, sourceFile string) (string, error) {
	if cfg.OriginalStoreFSPath != "" && strings.HasPrefix(filepath.ToSlash(sourceFile), "registry/") {
		base, err := filepath.Abs(cfg.OriginalStoreFSPath)
		if err == nil {
			clean := filepath.Clean(filepath.FromSlash(sourceFile))
			candidate := filepath.Join(base, clean)
			rel, relErr := filepath.Rel(base, candidate)
			if relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				if _, statErr := os.Stat(candidate); statErr == nil {
					return candidate, nil
				}
			}
		}
	}
	return cfg.LocalSBOMPath(sourceFile)
}

func loadAttestationKey(spec string) []byte {
	if strings.Contains(spec, "BEGIN ") {
		return []byte(spec)
	}
	b, err := os.ReadFile(spec)
	if err != nil {
		log.Printf("  WARNING: read ATTESTATION_PUBLIC_KEY %s: %v", spec, err)
		return nil
	}
	return b
}

package config

import (
	"os"
	"strings"
	"testing"
)

func TestLoad_Defaults(t *testing.T) {
	// Clear any env vars that might interfere.
	for _, key := range []string{
		"CLICKHOUSE_HOST", "CLICKHOUSE_PORT", "CLICKHOUSE_DATABASE",
		"SBOM_DIR", "API_PORT", "WORKER_BATCH_SIZE", "SKIP_OSV", "SBOM_LIMIT",
		"S3_BUCKETS", "S3_BUCKET",
		"DEDUP_BY_IMAGE_DIGEST",
		"MAX_CONCURRENT_UPLOADS",
		"ORIGIN",
		"CORS_ALLOWED_ORIGINS", "CORS_ALLOWED_METHODS", "CORS_ALLOWED_HEADERS",
		"CORS_ALLOW_CREDENTIALS", "CORS_MAX_AGE",
		"CRYPTO_POLICY_REFRESH_INTERVAL",
	} {
		os.Unsetenv(key)
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.ClickHouseHost != "localhost" {
		t.Errorf("expected default host localhost, got %s", cfg.ClickHouseHost)
	}
	if cfg.ClickHousePort != 9000 {
		t.Errorf("expected default port 9000, got %d", cfg.ClickHousePort)
	}
	if cfg.ClickHouseDatabase != "bomhort" {
		t.Errorf("expected default database bomhort, got %s", cfg.ClickHouseDatabase)
	}
	if cfg.SBOMDir != "./sboms" {
		t.Errorf("expected default SBOM dir ./sboms, got %s", cfg.SBOMDir)
	}
	if cfg.APIPort != 8080 {
		t.Errorf("expected default API port 8080, got %d", cfg.APIPort)
	}
	if cfg.CORSAllowedOrigins != "*" {
		t.Errorf("expected default CORSAllowedOrigins '*', got %q", cfg.CORSAllowedOrigins)
	}
	if cfg.CORSAllowedMethods != "" {
		t.Errorf("expected default CORSAllowedMethods empty, got %q", cfg.CORSAllowedMethods)
	}
	if cfg.CORSAllowedHeaders != "" {
		t.Errorf("expected default CORSAllowedHeaders empty, got %q", cfg.CORSAllowedHeaders)
	}
	if cfg.CORSAllowCredentials {
		t.Error("expected default CORSAllowCredentials false")
	}
	if cfg.CORSMaxAge != 86400 {
		t.Errorf("expected default CORSMaxAge 86400, got %d", cfg.CORSMaxAge)
	}
	if cfg.CryptoPolicyRefreshInterval != "60s" {
		t.Errorf("expected default crypto policy interval 60s, got %q", cfg.CryptoPolicyRefreshInterval)
	}
	if cfg.SkipOSV != false {
		t.Error("expected default SkipOSV=false")
	}
	if cfg.DedupByImageDigest {
		t.Error("expected default DedupByImageDigest=false")
	}
	if cfg.SBOMLimit != 0 {
		t.Errorf("expected default SBOMLimit=0, got %d", cfg.SBOMLimit)
	}
	if cfg.WorkerID == "" {
		t.Error("expected non-empty WorkerID (should be hostname)")
	}
	if cfg.MaxDocumentSizeMB != 50 {
		t.Errorf("expected default MaxDocumentSizeMB 50, got %d", cfg.MaxDocumentSizeMB)
	}
	if cfg.MaxUploadSizeMB != 50 {
		t.Errorf("expected default MaxUploadSizeMB 50, got %d", cfg.MaxUploadSizeMB)
	}
	if cfg.MaxConcurrentUploads != 10 {
		t.Errorf("expected default MaxConcurrentUploads 10, got %d", cfg.MaxConcurrentUploads)
	}
	if len(cfg.S3Buckets) != 0 {
		t.Errorf("expected no S3 buckets by default, got %d", len(cfg.S3Buckets))
	}
	if cfg.HasS3Sources() {
		t.Error("expected HasS3Sources()=false by default")
	}
}

func TestLoadDoesNotValidateAPIOwnedCryptoPolicyInterval(t *testing.T) {
	t.Setenv("CRYPTO_POLICY_REFRESH_INTERVAL", "invalid")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("shared configuration rejected API-only interval: %v", err)
	}
	if cfg.CryptoPolicyRefreshInterval != "invalid" {
		t.Fatalf("interval = %q", cfg.CryptoPolicyRefreshInterval)
	}
}

func TestLoad_CustomEnv(t *testing.T) {
	t.Setenv("CLICKHOUSE_HOST", "ch-prod")
	t.Setenv("CLICKHOUSE_PORT", "9440")
	t.Setenv("CLICKHOUSE_DATABASE", "mydb")
	t.Setenv("SBOM_DIR", "/data/sboms")
	t.Setenv("API_PORT", "9090")
	t.Setenv("WORKER_BATCH_SIZE", "100")
	t.Setenv("SKIP_OSV", "true")
	t.Setenv("SBOM_LIMIT", "500")
	t.Setenv("WORKER_ID", "test-worker-1")
	t.Setenv("MAX_UPLOAD_SIZE_MB", "250")
	t.Setenv("DEDUP_BY_IMAGE_DIGEST", "true")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.ClickHouseHost != "ch-prod" {
		t.Errorf("expected ch-prod, got %s", cfg.ClickHouseHost)
	}
	if cfg.ClickHousePort != 9440 {
		t.Errorf("expected 9440, got %d", cfg.ClickHousePort)
	}
	if cfg.ClickHouseDatabase != "mydb" {
		t.Errorf("expected mydb, got %s", cfg.ClickHouseDatabase)
	}
	if cfg.SBOMDir != "/data/sboms" {
		t.Errorf("expected /data/sboms, got %s", cfg.SBOMDir)
	}
	if cfg.APIPort != 9090 {
		t.Errorf("expected 9090, got %d", cfg.APIPort)
	}
	if cfg.WorkerBatchSize != 100 {
		t.Errorf("expected 100, got %d", cfg.WorkerBatchSize)
	}
	if cfg.SkipOSV != true {
		t.Error("expected SkipOSV=true")
	}
	if cfg.SBOMLimit != 500 {
		t.Errorf("expected 500, got %d", cfg.SBOMLimit)
	}
	if cfg.WorkerID != "test-worker-1" {
		t.Errorf("expected test-worker-1, got %s", cfg.WorkerID)
	}
	if cfg.MaxUploadSizeMB != 250 {
		t.Errorf("expected 250, got %d", cfg.MaxUploadSizeMB)
	}
	if !cfg.DedupByImageDigest {
		t.Error("expected DEDUP_BY_IMAGE_DIGEST=true")
	}
}

func TestLoad_MaxUploadSizeMB_Default(t *testing.T) {
	os.Unsetenv("MAX_UPLOAD_SIZE_MB")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	// The upload endpoint relies on this default being non-zero — a zero here
	// would make http.MaxBytesReader reject every request body.
	if cfg.MaxUploadSizeMB != 50 {
		t.Errorf("expected default MaxUploadSizeMB=50, got %d", cfg.MaxUploadSizeMB)
	}
}

func TestLoad_MaxConcurrentUploads(t *testing.T) {
	t.Run("zero disables the limit", func(t *testing.T) {
		t.Setenv("MAX_CONCURRENT_UPLOADS", "0")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if cfg.MaxConcurrentUploads != 0 {
			t.Fatalf("MaxConcurrentUploads = %d, want 0", cfg.MaxConcurrentUploads)
		}
	})

	t.Run("negative value is rejected", func(t *testing.T) {
		t.Setenv("MAX_CONCURRENT_UPLOADS", "-1")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MAX_CONCURRENT_UPLOADS") {
			t.Fatalf("Load() error = %v, want MAX_CONCURRENT_UPLOADS validation error", err)
		}
	})
}

func TestLoad_S3Buckets_SkipScan(t *testing.T) {
	// skipScan marks the dedicated push-upload target (#135): excluded from the
	// ingestion watcher's ListObjects scan, still usable for Get/PutObject.
	// Absent means false, so existing configs keep being scanned.
	t.Setenv("S3_BUCKETS", `[{"name":"scanned-bucket"},{"name":"push-bucket","skipScan":true}]`)
	os.Unsetenv("S3_BUCKET")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if len(cfg.S3Buckets) != 2 {
		t.Fatalf("expected 2 S3 buckets, got %d", len(cfg.S3Buckets))
	}
	if cfg.S3Buckets[0].SkipScan {
		t.Error("bucket[0].SkipScan = true, want false when the field is absent")
	}
	if !cfg.S3Buckets[1].SkipScan {
		t.Error("bucket[1].SkipScan = false, want true")
	}
}

func TestLoad_S3BucketsJSON(t *testing.T) {
	t.Setenv("S3_BUCKETS", `[{"name":"cncf-subproject-sboms","endpoint":"https://s3.amazonaws.com","region":"us-east-1","prefix":"k3s-io/"},{"name":"cncf-project-sboms","region":"eu-west-1","useSSL":true}]`)
	// Clear single-bucket env to avoid interference.
	os.Unsetenv("S3_BUCKET")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if len(cfg.S3Buckets) != 2 {
		t.Fatalf("expected 2 S3 buckets, got %d", len(cfg.S3Buckets))
	}
	if !cfg.HasS3Sources() {
		t.Error("expected HasS3Sources()=true")
	}

	b0 := cfg.S3Buckets[0]
	if b0.Name != "cncf-subproject-sboms" {
		t.Errorf("bucket[0].Name = %q, want %q", b0.Name, "cncf-subproject-sboms")
	}
	if b0.Prefix != "k3s-io/" {
		t.Errorf("bucket[0].Prefix = %q, want %q", b0.Prefix, "k3s-io/")
	}
	if b0.Region != "us-east-1" {
		t.Errorf("bucket[0].Region = %q, want %q", b0.Region, "us-east-1")
	}

	b1 := cfg.S3Buckets[1]
	if b1.Name != "cncf-project-sboms" {
		t.Errorf("bucket[1].Name = %q, want %q", b1.Name, "cncf-project-sboms")
	}
	if b1.Region != "eu-west-1" {
		t.Errorf("bucket[1].Region = %q, want %q", b1.Region, "eu-west-1")
	}
	// Endpoint should be empty (auto-resolved from region at client creation time).
	if b1.Endpoint != "" {
		t.Errorf("bucket[1].Endpoint = %q, want empty (auto-resolve from region)", b1.Endpoint)
	}
}

func TestLoad_OriginValidationAndNormalization(t *testing.T) {
	t.Setenv("ORIGIN", " CI ")
	t.Setenv("S3_BUCKETS", `[{"name":"from-ci","origin":"REGISTRY"}]`)
	t.Setenv("S3_BUCKET", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.Origin != "ci" || cfg.S3Buckets[0].Origin != "registry" {
		t.Fatalf("origins = (%q, %q), want (ci, registry)", cfg.Origin, cfg.S3Buckets[0].Origin)
	}

	t.Setenv("ORIGIN", "unknown")
	if _, err := Load(); err == nil {
		t.Fatal("Load() accepted an unknown ORIGIN")
	}
	t.Setenv("ORIGIN", "")
	t.Setenv("S3_BUCKETS", `[{"name":"bad","origin":"unknown"}]`)
	if _, err := Load(); err == nil {
		t.Fatal("Load() accepted an unknown bucket origin")
	}
}

func TestLoad_S3SingleBucket(t *testing.T) {
	os.Unsetenv("S3_BUCKETS")
	t.Setenv("S3_BUCKET", "my-sbom-bucket")
	t.Setenv("S3_ENDPOINT", "minio.local:9000")
	t.Setenv("S3_REGION", "us-west-2")
	t.Setenv("S3_PREFIX", "sboms/")
	t.Setenv("S3_USE_PATH_STYLE", "true")
	t.Setenv("S3_USE_SSL", "false")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if len(cfg.S3Buckets) != 1 {
		t.Fatalf("expected 1 S3 bucket, got %d", len(cfg.S3Buckets))
	}

	b := cfg.S3Buckets[0]
	if b.Name != "my-sbom-bucket" {
		t.Errorf("Name = %q, want %q", b.Name, "my-sbom-bucket")
	}
	if b.Endpoint != "minio.local:9000" {
		t.Errorf("Endpoint = %q, want %q", b.Endpoint, "minio.local:9000")
	}
	if b.Region != "us-west-2" {
		t.Errorf("Region = %q, want %q", b.Region, "us-west-2")
	}
	if b.Prefix != "sboms/" {
		t.Errorf("Prefix = %q, want %q", b.Prefix, "sboms/")
	}
	if !b.UsePathStyle {
		t.Error("expected UsePathStyle=true")
	}
}

func TestLoad_S3SharedCredentials(t *testing.T) {
	t.Setenv("S3_BUCKETS", `[{"name":"bucket-a"},{"name":"bucket-b","accessKey":"own-key","secretKey":"own-secret"}]`)
	t.Setenv("S3_ACCESS_KEY", "shared-key")
	t.Setenv("S3_SECRET_KEY", "shared-secret")
	os.Unsetenv("S3_BUCKET")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if len(cfg.S3Buckets) != 2 {
		t.Fatalf("expected 2 buckets, got %d", len(cfg.S3Buckets))
	}

	// bucket-a should inherit shared credentials.
	if cfg.S3Buckets[0].AccessKey != "shared-key" {
		t.Errorf("bucket-a.AccessKey = %q, want shared-key", cfg.S3Buckets[0].AccessKey)
	}
	// bucket-b should keep its own credentials.
	if cfg.S3Buckets[1].AccessKey != "own-key" {
		t.Errorf("bucket-b.AccessKey = %q, want own-key", cfg.S3Buckets[1].AccessKey)
	}
}

func TestLoad_S3InvalidJSON(t *testing.T) {
	t.Setenv("S3_BUCKETS", `not-valid-json`)
	os.Unsetenv("S3_BUCKET")

	_, err := Load()
	if err == nil {
		t.Fatal("expected error for invalid S3_BUCKETS JSON")
	}
}

func TestS3BucketNames(t *testing.T) {
	cfg := &Config{
		S3Buckets: []S3BucketConfig{
			{Name: "bucket-a", Prefix: "v1/"},
			{Name: "bucket-b"},
		},
	}
	got := cfg.S3BucketNames()
	if got != "bucket-a/v1/, bucket-b" {
		t.Errorf("S3BucketNames() = %q, want %q", got, "bucket-a/v1/, bucket-b")
	}
}

func TestLoad_ClusterName_Default(t *testing.T) {
	os.Unsetenv("CLUSTER_NAME")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.ClusterName != "" {
		t.Errorf("expected default ClusterName=\"\", got %q", cfg.ClusterName)
	}
}

func TestLoad_ClusterName_Custom(t *testing.T) {
	t.Setenv("CLUSTER_NAME", "production-eu-west-1")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.ClusterName != "production-eu-west-1" {
		t.Errorf("expected ClusterName=\"production-eu-west-1\", got %q", cfg.ClusterName)
	}
}

func TestLoad_S3BucketClusterOverride(t *testing.T) {
	t.Setenv("S3_BUCKETS", `[{"name":"prod-bucket","cluster":"prod-eu"},{"name":"staging-bucket","cluster":"staging"},{"name":"default-bucket"}]`)
	t.Setenv("CLUSTER_NAME", "global-fallback")
	os.Unsetenv("S3_BUCKET")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if len(cfg.S3Buckets) != 3 {
		t.Fatalf("expected 3 buckets, got %d", len(cfg.S3Buckets))
	}

	// Bucket with explicit cluster.
	if cfg.S3Buckets[0].Cluster != "prod-eu" {
		t.Errorf("bucket[0].Cluster = %q, want \"prod-eu\"", cfg.S3Buckets[0].Cluster)
	}
	if cfg.S3Buckets[1].Cluster != "staging" {
		t.Errorf("bucket[1].Cluster = %q, want \"staging\"", cfg.S3Buckets[1].Cluster)
	}
	// Bucket without cluster — stays empty (watcher resolves to ClusterName at runtime).
	if cfg.S3Buckets[2].Cluster != "" {
		t.Errorf("bucket[2].Cluster = %q, want \"\" (empty, fallback to ClusterName)", cfg.S3Buckets[2].Cluster)
	}

	// Global ClusterName is the fallback.
	if cfg.ClusterName != "global-fallback" {
		t.Errorf("ClusterName = %q, want \"global-fallback\"", cfg.ClusterName)
	}
}
func TestLoad_Auth_DefaultsDisabled(t *testing.T) {
	for _, k := range []string{"AUTH_ENABLED", "SERVICE_TOKEN", "API_KEYS"} {
		os.Unsetenv(k)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.AuthEnabled {
		t.Error("expected AuthEnabled=false by default")
	}
	if cfg.ServiceToken != "" {
		t.Errorf("expected empty ServiceToken by default, got %q", cfg.ServiceToken)
	}
	if cfg.APIKeys != nil {
		t.Errorf("expected nil APIKeys by default, got %v", cfg.APIKeys)
	}
}
func TestLoad_Auth_ServiceTokenMode(t *testing.T) {
	t.Setenv("AUTH_ENABLED", "true")
	t.Setenv("SERVICE_TOKEN", "my-secret-token")
	os.Unsetenv("API_KEYS")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if !cfg.AuthEnabled {
		t.Error("expected AuthEnabled=true")
	}
	if cfg.ServiceToken != "my-secret-token" {
		t.Errorf("ServiceToken = %q, want \"my-secret-token\"", cfg.ServiceToken)
	}
}
func TestLoad_Auth_APIKeysMode(t *testing.T) {
	t.Setenv("AUTH_ENABLED", "true")
	t.Setenv("API_KEYS", "key1, key2 ,  key3,  ,key4")
	os.Unsetenv("SERVICE_TOKEN")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if !cfg.AuthEnabled {
		t.Error("expected AuthEnabled=true")
	}
	expected := []string{"key1", "key2", "key3", "key4"}
	if len(cfg.APIKeys) != len(expected) {
		t.Fatalf("expected %d keys, got %d: %v", len(expected), len(cfg.APIKeys), cfg.APIKeys)
	}
	for i, want := range expected {
		if cfg.APIKeys[i] != want {
			t.Errorf("APIKeys[%d] = %q, want %q", i, cfg.APIKeys[i], want)
		}
	}
}
func TestLoad_Auth_EmptyAPIKeysString(t *testing.T) {
	t.Setenv("AUTH_ENABLED", "true")
	t.Setenv("API_KEYS", "   ,   ,   ")
	os.Unsetenv("SERVICE_TOKEN")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.APIKeys != nil {
		t.Errorf("expected nil APIKeys for whitespace-only input, got %v", cfg.APIKeys)
	}
}

func TestLoad_Auth_NamedAPIKeysJSON(t *testing.T) {
	t.Setenv("AUTH_ENABLED", "true")
	t.Setenv("API_KEYS_JSON", `[
		{
			"name": "ci-upload",
			"secret": "ci-secret",
			"scope": {
				"origins": ["ci"],
				"clusters": ["prod-cluster"]
			}
		}
	]`)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if len(cfg.NamedAPIKeys) != 1 {
		t.Fatalf("expected 1 named API key, got %d", len(cfg.NamedAPIKeys))
	}
	if cfg.NamedAPIKeys[0].Name != "ci-upload" {
		t.Errorf("expected name 'ci-upload', got %q", cfg.NamedAPIKeys[0].Name)
	}
	if cfg.NamedAPIKeys[0].Secret != "ci-secret" {
		t.Errorf("expected secret 'ci-secret', got %q", cfg.NamedAPIKeys[0].Secret)
	}
	if cfg.NamedAPIKeys[0].Scope.DefaultOrigin() != "ci" {
		t.Errorf("expected default origin 'ci', got %q", cfg.NamedAPIKeys[0].Scope.DefaultOrigin())
	}
}

func TestLoad_Auth_InvalidAPIKeysJSON(t *testing.T) {
	t.Setenv("AUTH_ENABLED", "true")
	t.Setenv("API_KEYS_JSON", `[{"name": "k1", "secret": ""}]`)
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for empty secret, got nil")
	}
	if !strings.Contains(err.Error(), "invalid API_KEYS_JSON") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoad_Auth_ReusedServiceTokenError(t *testing.T) {
	t.Setenv("AUTH_ENABLED", "true")
	t.Setenv("SERVICE_TOKEN", "shared-secret")
	t.Setenv("API_KEYS_JSON", `[{"name": "team-key", "secret": "shared-secret"}]`)
	_, err := Load()
	if err == nil {
		t.Fatal("expected error when named key reuses SERVICE_TOKEN, got nil")
	}
	if !strings.Contains(err.Error(), "reuses SERVICE_TOKEN secret") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoad_Auth_ReusedAPIKeyError(t *testing.T) {
	t.Setenv("AUTH_ENABLED", "true")
	t.Setenv("API_KEYS", "flat-key-1,flat-key-2")
	t.Setenv("API_KEYS_JSON", `[{"name": "team-key", "secret": "flat-key-1"}]`)
	_, err := Load()
	if err == nil {
		t.Fatal("expected error when named key reuses API_KEYS secret, got nil")
	}
	if !strings.Contains(err.Error(), "reuses a secret from API_KEYS") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoad_IgnorePrefix_Default(t *testing.T) {
	os.Unsetenv("SBOM_IGNORE_PREFIX")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.IgnorePrefix != "_" {
		t.Errorf("expected default IgnorePrefix=\"_\", got %q", cfg.IgnorePrefix)
	}
}

func TestLoad_IgnorePrefix_Custom(t *testing.T) {
	t.Setenv("SBOM_IGNORE_PREFIX", "demo-")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.IgnorePrefix != "demo-" {
		t.Errorf("expected IgnorePrefix=\"demo-\", got %q", cfg.IgnorePrefix)
	}
}

func TestLoad_IgnorePrefix_Empty(t *testing.T) {
	// An explicitly empty value disables the skip; it must not fall back to "_".
	t.Setenv("SBOM_IGNORE_PREFIX", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.IgnorePrefix != "" {
		t.Errorf("expected empty IgnorePrefix, got %q", cfg.IgnorePrefix)
	}
}

func TestLoad_S3SharedSettingsInheritance(t *testing.T) {
	t.Setenv("S3_BUCKETS", `[{"name":"bucket-a"},{"name":"bucket-b","endpoint":"custom.endpoint.io","region":"ap-southeast-1","usePathStyle":true,"useSSL":false}]`)
	t.Setenv("S3_ENDPOINT", "shared.endpoint.io")
	t.Setenv("S3_REGION", "eu-central-1")
	t.Setenv("S3_USE_PATH_STYLE", "true")
	t.Setenv("S3_USE_SSL", "true")
	os.Unsetenv("S3_BUCKET")
	os.Unsetenv("S3_ACCESS_KEY")
	os.Unsetenv("S3_SECRET_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if len(cfg.S3Buckets) != 2 {
		t.Fatalf("expected 2 buckets, got %d", len(cfg.S3Buckets))
	}

	// bucket-a should inherit all shared settings.
	a := cfg.S3Buckets[0]
	if a.Endpoint != "shared.endpoint.io" {
		t.Errorf("bucket-a.Endpoint = %q, want \"shared.endpoint.io\"", a.Endpoint)
	}
	if a.Region != "eu-central-1" {
		t.Errorf("bucket-a.Region = %q, want \"eu-central-1\"", a.Region)
	}
	if !a.UsePathStyle {
		t.Error("bucket-a.UsePathStyle should be true (inherited)")
	}
	if a.UseSSL == nil || !*a.UseSSL {
		t.Error("bucket-a.UseSSL should be true (inherited)")
	}

	// bucket-b should keep its own settings.
	b := cfg.S3Buckets[1]
	if b.Endpoint != "custom.endpoint.io" {
		t.Errorf("bucket-b.Endpoint = %q, want \"custom.endpoint.io\"", b.Endpoint)
	}
	if b.Region != "ap-southeast-1" {
		t.Errorf("bucket-b.Region = %q, want \"ap-southeast-1\"", b.Region)
	}
	if !b.UsePathStyle {
		t.Error("bucket-b.UsePathStyle should be true (own setting)")
	}
	if b.UseSSL == nil || *b.UseSSL {
		t.Error("bucket-b.UseSSL should be false (own setting)")
	}
}

func TestLoad_TEABaseURL(t *testing.T) {
	t.Setenv("TEA_BASE_URL", "https://transparency.example.com/api/v1/tea/")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.TEABaseURL != "https://transparency.example.com/api/v1/tea" {
		t.Errorf("TEABaseURL = %q, want 'https://transparency.example.com/api/v1/tea'", cfg.TEABaseURL)
	}
}

// SBOM_DIR_DISABLED is how the Helm chart says no volume backs SBOM_DIR
// (#590). The path stays configured, but nothing may resolve a file under it.
func TestLoad_SBOMDirDisabled(t *testing.T) {
	t.Setenv("SBOM_DIR", "/tmp/sboms")
	t.Setenv("SBOM_DIR_DISABLED", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	// Valid files, including names starting with dots or containing whitespace.
	for _, good := range []struct {
		rel  string
		want string
	}{
		{"pushed/a.spdx.json", "/tmp/sboms/pushed/a.spdx.json"},
		{"direct.spdx.json", "/tmp/sboms/direct.spdx.json"},
		{"..dots.spdx.json", "/tmp/sboms/..dots.spdx.json"},
		{"...json", "/tmp/sboms/...json"},
		{"..data/file.spdx.json", "/tmp/sboms/..data/file.spdx.json"},
		{" lead.spdx.json", "/tmp/sboms/ lead.spdx.json"},
		{"trail.spdx.json ", "/tmp/sboms/trail.spdx.json "},
	} {
		if got, err := cfg.LocalSBOMPath(good.rel); err != nil || got != good.want {
			t.Errorf("LocalSBOMPath(%q) = %q, %v; want %q", good.rel, got, err, good.want)
		}
	}

	// Traversal and invalid paths must be rejected.
	for _, bad := range []string{
		"../../etc/passwd",
		"pushed/../../etc/passwd",
		"..",
		"",
		"/etc/passwd",
		"/tmp/sboms/pushed/a.spdx.json",
	} {
		if got, err := cfg.LocalSBOMPath(bad); err == nil {
			t.Errorf("LocalSBOMPath(%q) = %q, want error for invalid/traversal path", bad, got)
		}
	}

	t.Setenv("SBOM_DIR_DISABLED", "true")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.SBOMDir != "/tmp/sboms" {
		t.Errorf("SBOMDir = %q, want it left as configured", cfg.SBOMDir)
	}
	if cfg.HasLocalSBOMDir() {
		t.Error("HasLocalSBOMDir() = true with SBOM_DIR_DISABLED=true")
	}
	if got, err := cfg.LocalSBOMPath("pushed/a.spdx.json"); err == nil {
		t.Errorf("LocalSBOMPath = %q, want an error without a shared directory", got)
	}
}

func TestLoad_CORS(t *testing.T) {
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://dashboard.example.com,https://admin.internal")
	t.Setenv("CORS_ALLOWED_METHODS", "GET,POST,PATCH,OPTIONS")
	t.Setenv("CORS_ALLOWED_HEADERS", "Authorization,Content-Type,X-API-Key")
	t.Setenv("CORS_ALLOW_CREDENTIALS", "true")
	t.Setenv("CORS_MAX_AGE", "3600")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.CORSAllowedOrigins != "https://dashboard.example.com,https://admin.internal" {
		t.Errorf("CORSAllowedOrigins = %q", cfg.CORSAllowedOrigins)
	}
	if cfg.CORSAllowedMethods != "GET, POST, PATCH, OPTIONS" {
		t.Errorf("CORSAllowedMethods = %q", cfg.CORSAllowedMethods)
	}
	if cfg.CORSAllowedHeaders != "Authorization,Content-Type,X-API-Key" {
		t.Errorf("CORSAllowedHeaders = %q", cfg.CORSAllowedHeaders)
	}
	if !cfg.CORSAllowCredentials {
		t.Error("expected CORSAllowCredentials=true")
	}
	if cfg.CORSMaxAge != 3600 {
		t.Errorf("CORSMaxAge = %d, want 3600", cfg.CORSMaxAge)
	}
}

func TestLoad_CORS_MaxAgeZero(t *testing.T) {
	t.Setenv("CORS_MAX_AGE", "0")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.CORSMaxAge != 0 {
		t.Errorf("CORSMaxAge = %d, want 0", cfg.CORSMaxAge)
	}
}

func TestLoad_CORS_MaxAgeInvalidAndNegative(t *testing.T) {
	t.Run("invalid string", func(t *testing.T) {
		t.Setenv("CORS_MAX_AGE", "notanumber")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if cfg.CORSMaxAge != 86400 {
			t.Errorf("CORSMaxAge = %d, want 86400", cfg.CORSMaxAge)
		}
	})

	t.Run("negative number", func(t *testing.T) {
		t.Setenv("CORS_MAX_AGE", "-10")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if cfg.CORSMaxAge != 86400 {
			t.Errorf("CORSMaxAge = %d, want 86400", cfg.CORSMaxAge)
		}
	})
}

func TestLoad_CORS_MethodsNormalization(t *testing.T) {
	t.Setenv("CORS_ALLOWED_METHODS", "get, patch, options")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.CORSAllowedMethods != "GET, PATCH, OPTIONS" {
		t.Errorf("CORSAllowedMethods = %q, want 'GET, PATCH, OPTIONS'", cfg.CORSAllowedMethods)
	}
}

func TestLoad_MaxDocumentSizeMB(t *testing.T) {
	for in, want := range map[string]int{"0": 0, "200": 200, "-1": 50, "99999999999": 50, "abc": 50} {
		t.Setenv("MAX_DOCUMENT_SIZE_MB", in)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.MaxDocumentSizeMB; got != want {
			t.Errorf("MAX_DOCUMENT_SIZE_MB=%q: got %d, want %d", in, got, want)
		}
	}
}

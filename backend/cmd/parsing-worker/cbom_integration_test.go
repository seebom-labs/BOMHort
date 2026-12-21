package main

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestProcessCBOMIntegration(t *testing.T) {
	if os.Getenv("CLICKHOUSE_HOST") == "" {
		t.Skip("CLICKHOUSE_HOST not set")
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.SkipOSV = true
	client, err := clickhouse.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	const input = `{"bomFormat":"CycloneDX","specVersion":"1.6",
	 "metadata":{"timestamp":"2026-01-02T03:04:05Z","component":{"type":"application","name":"app","version":"1"}},
	 "components":[
	  {"type":"library","bom-ref":"lib","name":"lib","licenses":[{"license":{"id":"MIT"}}]},
	  {"type":"cryptographic-asset","bom-ref":"rsa","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm"}},
	  {"type":"application","bom-ref":"service","name":"service","properties":[{"name":"tls:default:group","value":"X25519"}]}],
	 "dependencies":[{"ref":"lib","dependsOn":["rsa"]}]}`
	job := models.IngestionJob{SourceFile: "test.cdx.json", SHA256Hash: uuid.NewString(), Cluster: "c", Namespace: "n", Project: "p"}
	open := func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(input)), nil }
	ctx := context.Background()
	err = processSBOMJob(ctx, cfg, client, nil, func() *license.ExceptionIndex { return nil }, nil, nil, nil, open, nil, nil, nil, job)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.NewSHA1(uuid.NameSpaceDNS, []byte(job.SHA256Hash))
	got, err := client.QueryCryptoDocument(ctx, id.String(), 1, 50)
	if err != nil || !got.Inspected || len(got.Data) != 1 || got.Data[0].QuantumClass != cbom.QuantumVulnerable ||
		got.Source == nil || got.Source.Timestamp != "2026-01-02T03:04:05Z" ||
		len(got.Endpoints) != 1 || got.Endpoints[0].DefaultProbe.Group != "X25519" {
		t.Fatalf("crypto result: %+v, %v", got, err)
	}
	var names []string
	if err := client.Conn.QueryRow(ctx, "SELECT package_names FROM sbom_packages FINAL WHERE sbom_id = ?", id).Scan(&names); err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || names[0] != "lib" || names[1] != "service" {
		t.Fatalf("package names = %v", names)
	}
	var cluster, namespace, project string
	if err := client.Conn.QueryRow(ctx, "SELECT cluster, namespace, project FROM crypto_assets FINAL WHERE sbom_id = ?", id).Scan(&cluster, &namespace, &project); err != nil {
		t.Fatal(err)
	}
	if cluster != "c" || namespace != "n" || project != "p" {
		t.Fatalf("ownership = %q/%q/%q", cluster, namespace, project)
	}
}

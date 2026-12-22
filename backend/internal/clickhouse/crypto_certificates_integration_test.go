package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoCertificatesIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	id := uuid.New()
	name := "crypto-certs-" + id.String()
	now := time.Now().UTC()
	if err := c.InsertSBOM(ctx, &models.SBOM{
		SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "CycloneDX-1.6",
		DocumentName: name, DocumentVersion: "1", Project: name, Cluster: "prod", Namespace: "ns", Tags: []string{"cncf"}, CreationDate: now, SHA256Hash: uuid.NewString(),
	}); err != nil {
		t.Fatal(err)
	}
	cert := func(name, expiry string) cbom.Asset {
		return cbom.Asset{Name: name, Properties: cbom.CryptoProperties{AssetType: "certificate",
			Certificate: &cbom.CertificateProperties{NotValidAfter: expiry}}}
	}
	assets := []cbom.Asset{
		cert("expired", "2025-01-01T00:00:00Z"),
		cert("offset", "2026-01-01T01:00:00+01:00"),
		cert("future", "2026-01-01T00:00:00.000000001Z"),
		cert("missing", ""), cert("bad", "2026-99-99T00:00:00Z"), cert("date-only", "2026-01-01"),
		cert("bad-zone", "2026-01-01T00:00:00+99:99"),
		cert("old-out-of-range", "1500-01-01T00:00:00Z"),
		cert("bad-month", "2026-00-01T00:00:00Z"),
		cert("bad-hour", "2026-01-01T25:00:00Z"),
		{Name: "not-certificate", Properties: cbom.CryptoProperties{AssetType: "algorithm"}},
	}
	if err := c.InsertCrypto(ctx, id, now, "", "", name, assets); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first, err := c.QueryCryptoCertificates(ctx, name, false, cutoff, 1, 1)
	if err != nil || first.Total != 2 || len(first.Data) != 1 || first.Data[0].Name != "expired" {
		t.Fatalf("first page: %+v, %v", first, err)
	}
	second, err := c.QueryCryptoCertificates(ctx, name, false, cutoff, 2, 1)
	if err != nil || second.Total != 2 || len(second.Data) != 1 || second.Data[0].Name != "offset" {
		t.Fatalf("second page: %+v, %v", second, err)
	}
	filtered, err := c.QueryCryptoCertificatesFiltered(ctx, CryptoInventoryFilters{Project: name, Cluster: "prod", Namespace: "other", Tag: "cncf"}, cutoff, 1, 50)
	if err != nil || filtered.Total != 0 {
		t.Fatalf("ownership filter: %+v, %v", filtered, err)
	}
}

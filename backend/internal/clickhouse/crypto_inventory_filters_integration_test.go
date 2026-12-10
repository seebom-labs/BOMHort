package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoInventoryScopeFiltersIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	name := "crypto-filter-" + uuid.NewString()
	now := time.Now().UTC()
	add := func(version, cluster, namespace, tag, algorithm string) {
		t.Helper()
		id := uuid.New()
		if err := c.InsertSBOM(ctx, &models.SBOM{
			SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "CycloneDX-1.6",
			DocumentName: name, DocumentVersion: version, Project: name, Cluster: cluster, Namespace: namespace,
			Tags: []string{tag}, CreationDate: now, SHA256Hash: uuid.NewString(),
		}); err != nil {
			t.Fatal(err)
		}
		if err := c.InsertCrypto(ctx, id, now, cluster, namespace, name,
			[]cbom.Asset{{Name: algorithm, Properties: cbom.CryptoProperties{AssetType: "algorithm"}}}); err != nil {
			t.Fatal(err)
		}
	}
	add("1", "prod", "old", "cncf", "RSA")
	add("2", "prod", "old", "cncf", "ECDSA")
	add("3", "stage", "new", "other", "ML-KEM-768")
	filters := CryptoInventoryFilters{Project: name, Cluster: "prod", Namespace: "old", Tag: "cncf"}
	got, err := c.QueryCryptoInventoryFiltered(ctx, filters, 1, 50)
	if err != nil || got.Total != 1 || got.Data[0].Name != "ECDSA" {
		t.Fatalf("latest within scope: %+v, %v", got, err)
	}
	coverage, err := c.QueryCryptoCoverageFiltered(ctx, filters)
	if err != nil || coverage.Documents != 1 || coverage.WithAssets != 1 || coverage.Uninspected != 0 {
		t.Fatalf("scoped coverage: %+v, %v", coverage, err)
	}
	filters.Historical = true
	got, err = c.QueryCryptoInventoryFiltered(ctx, filters, 1, 50)
	if err != nil || got.Total != 2 {
		t.Fatalf("historical within scope: %+v, %v", got, err)
	}
	coverage, err = c.QueryCryptoCoverageFiltered(ctx, filters)
	if err != nil || coverage.Documents != 2 {
		t.Fatalf("historical scoped coverage: %+v, %v", coverage, err)
	}
	cursor, err := c.StreamCryptoInventoryFiltered(ctx, filters)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for cursor.Next() {
		count++
	}
	if err := cursor.Err(); err != nil || count != 2 {
		t.Fatalf("filtered export count %d: %v", count, err)
	}
	if err := cursor.Close(); err != nil {
		t.Fatal(err)
	}
	filters.Namespace = "new"
	got, err = c.QueryCryptoInventoryFiltered(ctx, filters, 1, 50)
	if err != nil || got.Total != 0 {
		t.Fatalf("intersected filters: %+v, %v", got, err)
	}
}

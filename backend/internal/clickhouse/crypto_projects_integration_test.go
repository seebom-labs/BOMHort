package clickhouse

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoProjectIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	name := "crypto-" + uuid.NewString()
	now := time.Now().UTC()
	add := func(version, cluster string, at time.Time, inspect bool) uuid.UUID {
		t.Helper()
		id := uuid.New()
		if err := c.InsertSBOM(ctx, &models.SBOM{
			SBOMID: id, IngestedAt: at, SourceFile: id.String(), SPDXVersion: "CycloneDX-1.6",
			DocumentName: name, DocumentVersion: version, Project: name, Cluster: cluster,
			CreationDate: at, SHA256Hash: uuid.NewString(),
		}); err != nil {
			t.Fatal(err)
		}
		if inspect {
			assets := []cbom.Asset{{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm"}}}
			if err := c.InsertCrypto(ctx, id, at, cluster, "", name, assets); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	add("1.0", "older", now.Add(time.Hour), true)
	first := add("2.0", "production", now, true)
	second := add("2.0", "staging", now, false)
	result, err := c.QueryProjectCrypto(ctx, name, "", 1, 50)
	if err != nil || result.Version != "2.0" || result.Total != 2 || len(result.Data) != 2 {
		t.Fatalf("latest: %+v, %v", result, err)
	}
	byID := map[string]CryptoProjectDocument{}
	for _, doc := range result.Data {
		byID[doc.SBOMID] = doc
	}
	if d := byID[first.String()]; !d.Inspected || d.AssetCount != 1 || d.Cluster != "production" {
		t.Errorf("inspected: %+v", d)
	}
	if d := byID[second.String()]; d.Inspected || d.AssetCount != 0 || d.Cluster != "staging" {
		t.Errorf("uninspected: %+v", d)
	}
	result, err = c.QueryProjectCrypto(ctx, name, "1.0", 1, 50)
	if err != nil || result.Total != 1 || result.Data[0].Cluster != "older" {
		t.Fatalf("older: %+v, %v", result, err)
	}
	if _, err := c.QueryProjectCrypto(ctx, uuid.NewString(), "", 1, 50); !errors.Is(err, ErrSBOMNotFound) {
		t.Errorf("unknown project: %v", err)
	}
}

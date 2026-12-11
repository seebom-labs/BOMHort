package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoCoverageIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	before, err := c.QueryCryptoCoverage(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	name := "crypto-coverage-" + uuid.NewString()
	now := time.Now().UTC()
	add := func(version string, inspect bool, assets []cbom.Asset) {
		t.Helper()
		id := uuid.New()
		if err := c.InsertSBOM(ctx, &models.SBOM{
			SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "CycloneDX-1.6",
			DocumentName: name, DocumentVersion: version, Project: name, CreationDate: now, SHA256Hash: uuid.NewString(),
		}); err != nil {
			t.Fatal(err)
		}
		if inspect {
			if err := c.InsertCrypto(ctx, id, now, "", "", name, assets); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("1.0", true, nil)
	add("2.0", false, nil)
	add("2.0", true, nil)
	add("2.0", true, []cbom.Asset{{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm"}}})
	latest, err := c.QueryCryptoCoverage(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if latest.Documents-before.Documents != 3 || latest.Inspected-before.Inspected != 2 ||
		latest.WithAssets-before.WithAssets != 1 || latest.WithoutAssets-before.WithoutAssets != 1 ||
		latest.Uninspected-before.Uninspected != 1 {
		t.Fatalf("before: %+v, latest: %+v", before, latest)
	}
	history, err := c.QueryCryptoCoverage(ctx, true)
	if err != nil || history.Documents < latest.Documents+1 || history.WithoutAssets < latest.WithoutAssets+1 {
		t.Fatalf("latest: %+v, history: %+v, error: %v", latest, history, err)
	}
}

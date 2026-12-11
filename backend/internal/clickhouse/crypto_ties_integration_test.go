package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoGenerationTimestampTieIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	id := uuid.New()
	name := "crypto-tie-" + uuid.NewString()
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := c.InsertSBOM(ctx, &models.SBOM{
		SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "CycloneDX-1.6",
		DocumentName: name, DocumentVersion: "1", Project: name, CreationDate: now, SHA256Hash: uuid.NewString(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertCrypto(ctx, id, now, "", "", name, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertCrypto(ctx, id, now, "", "", name, []cbom.Asset{{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm"}}}); err != nil {
		t.Fatal(err)
	}
	var selected uint64
	for i := 0; i < 3; i++ {
		doc, err := c.QueryCryptoDocument(ctx, id.String(), 1, 50)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			selected = doc.Total
		}
		project, err := c.QueryProjectCrypto(ctx, name, "", 1, 50)
		if err != nil || len(project.Data) != 1 || project.Data[0].AssetCount != selected || doc.Total != selected {
			t.Fatalf("document %+v, project %+v, error %v", doc, project, err)
		}
		inventory, err := c.QueryCryptoInventory(ctx, name, "", false, 1, 50)
		if err != nil || inventory.Total != selected {
			t.Fatalf("inventory %+v, error %v, expected %d", inventory, err, selected)
		}
	}
}

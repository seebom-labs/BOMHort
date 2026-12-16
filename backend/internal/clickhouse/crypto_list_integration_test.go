package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoListCountsIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	now := time.Now().UTC()
	project, cluster, namespace := uuid.NewString(), uuid.NewString(), uuid.NewString()
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	for _, id := range ids {
		if err := c.InsertSBOM(ctx, &models.SBOM{
			SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "CycloneDX-1.6",
			DocumentName: project, DocumentVersion: "1", Project: project, Cluster: cluster, Namespace: namespace,
			CreationDate: now, SHA256Hash: uuid.NewString(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.InsertCrypto(ctx, ids[1], now, cluster, namespace, project, nil); err != nil {
		t.Fatal(err)
	}
	assets := []cbom.Asset{{Name: "RSA"}, {Name: "TLS"}}
	if err := c.InsertCrypto(ctx, ids[2], now, cluster, namespace, project, assets); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertCrypto(ctx, ids[2], now.Add(time.Second), cluster, namespace, project, assets[:1]); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		get  func() (*dto.PaginatedResponse[dto.SBOMListItem], error)
	}{
		{"fleet", func() (*dto.PaginatedResponse[dto.SBOMListItem], error) {
			return c.QuerySBOMs(ctx, 1, 50, "", project, "", "", "", "", "", 0, ExtraFieldFilter{})
		}},
		{"project", func() (*dto.PaginatedResponse[dto.SBOMListItem], error) {
			return c.QueryProjectSBOMs(ctx, project, 1, 50)
		}},
		{"cluster", func() (*dto.PaginatedResponse[dto.SBOMListItem], error) {
			return c.QueryClusterSBOMs(ctx, cluster, 1, 50, "", "", "", "")
		}},
		{"namespace", func() (*dto.PaginatedResponse[dto.SBOMListItem], error) {
			return c.QueryNamespaceSBOMs(ctx, namespace, cluster, "", 1, 50)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := tt.get()
			if err != nil || len(result.Data) != 3 {
				t.Fatalf("list: %+v, %v", result, err)
			}
			byID := make(map[string]dto.SBOMListItem)
			for _, item := range result.Data {
				byID[item.SBOMID] = item
			}
			if byID[ids[0].String()].CryptoInspected ||
				!byID[ids[1].String()].CryptoInspected || byID[ids[1].String()].CryptoAssetCount != 0 ||
				!byID[ids[2].String()].CryptoInspected || byID[ids[2].String()].CryptoAssetCount != 1 {
				t.Fatalf("crypto inspection counts: %+v", byID)
			}
		})
	}
}

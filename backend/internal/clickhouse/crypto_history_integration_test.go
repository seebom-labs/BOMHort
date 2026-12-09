package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoHistoryIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	name := "crypto-history-" + uuid.NewString()
	now := time.Now().UTC()
	for i, entry := range []struct {
		version, cluster, namespace string
		inspect                     bool
		assets                      []cbom.Asset
	}{
		{"1", "prod", "team", true, []cbom.Asset{
			{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm"}},
			{Name: "SHA-256", Properties: cbom.CryptoProperties{AssetType: "algorithm"}},
			{Name: "SECP384R1MLKEM768", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{Curve: "P-384"}}},
			{Name: "certificate", Properties: cbom.CryptoProperties{AssetType: "certificate"}},
		}},
		{"2", "prod", "team", true, []cbom.Asset{{Name: "ML-KEM-768", Properties: cbom.CryptoProperties{AssetType: "algorithm"}}}},
		{"2", "prod", "team", false, nil},
		{"2", "dev", "team", true, nil},
		{"", "dev", "team", false, nil},
	} {
		id := uuid.New()
		at := now.Add(time.Duration(i) * time.Second)
		if err := c.InsertSBOM(ctx, &models.SBOM{SBOMID: id, IngestedAt: at, SourceFile: id.String(),
			SPDXVersion: "CycloneDX-1.6", DocumentName: name, DocumentVersion: entry.version,
			Project: name, Cluster: entry.cluster, Namespace: entry.namespace, CreationDate: at, SHA256Hash: uuid.NewString()}); err != nil {
			t.Fatal(err)
		}
		if entry.inspect {
			if err := c.InsertCrypto(ctx, id, at, entry.cluster, entry.namespace, name, entry.assets); err != nil {
				t.Fatal(err)
			}
		}
	}
	first, err := c.QueryCryptoHistory(ctx, name, 1, 2)
	if err != nil || first.Total != 4 || len(first.Data) != 2 || first.Data[0].Version != "" ||
		first.Data[1].Cluster != "dev" || first.Data[1].Inspected != 1 || first.Data[1].WithAssets != 0 {
		t.Fatalf("first page: %+v, %v", first, err)
	}
	second, err := c.QueryCryptoHistory(ctx, name, 2, 2)
	if err != nil || len(second.Data) != 2 {
		t.Fatalf("second page: %+v, %v", second, err)
	}
	if row := second.Data[0]; row.Version != "2" || row.Documents != 2 || row.Inspected != 1 || row.WithAssets != 1 || row.PQC != 1 || row.QuantumVulnerable != 0 {
		t.Fatalf("version 2: %+v", row)
	}
	if row := second.Data[1]; row.Version != "1" || row.Assets != 4 || row.QuantumVulnerable != 1 ||
		row.QuantumReduced != 1 || row.Unknown != 2 || row.PQC != 0 {
		t.Fatalf("version 1: %+v", row)
	}
}

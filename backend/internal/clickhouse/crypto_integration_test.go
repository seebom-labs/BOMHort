package clickhouse

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	json "github.com/goccy/go-json"
	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoDocumentIntegration(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	id := uuid.New()
	now := time.Now().UTC()
	if err := c.InsertSBOM(ctx, &models.SBOM{
		SBOMID: id, IngestedAt: now, SourceFile: "test.cdx.json", SPDXVersion: "CycloneDX-1.6",
		DocumentName: "crypto-test", CreationDate: now, SHA256Hash: uuid.NewString(),
	}); err != nil {
		t.Fatal(err)
	}

	result, err := c.QueryCryptoDocument(ctx, id.String(), 1, 1)
	if err != nil || result.Inspected || result.Total != 0 {
		t.Fatalf("before inspection: %+v, %v", result, err)
	}
	assets := []cbom.Asset{
		{Name: "RSA-2048", Ref: "rsa", Properties: cbom.CryptoProperties{AssetType: "algorithm"}, UsedByRefs: []string{"lib"}},
		{Name: "ML-KEM-768", Ref: "kem", Properties: cbom.CryptoProperties{AssetType: "algorithm"}},
	}
	if err := c.InsertCrypto(ctx, id, now, "cluster", "ns", "project", assets); err != nil {
		t.Fatal(err)
	}
	pageEvidence := cbom.Evidence{Endpoints: []cbom.Endpoint{{Ref: "service", DefaultProbe: cbom.TLSProbe{Group: "X25519MLKEM768", Signature: "SHA256withECDSA"}}}}
	if err := c.InsertCrypto(ctx, id, now.Add(time.Second), "cluster", "ns", "project", assets, pageEvidence); err != nil {
		t.Fatal(err)
	}
	result, err = c.QueryCryptoDocument(ctx, id.String(), 2, 1)
	if err != nil || !result.Inspected || result.Total != 2 || len(result.Data) != 1 || result.Data[0].QuantumClass != cbom.PostQuantum ||
		len(result.Endpoints) != 1 || result.Endpoints[0].DefaultProbe.GroupClass != cbom.Hybrid ||
		result.Endpoints[0].DefaultProbe.SignatureClass != cbom.QuantumVulnerable ||
		result.Endpoints[0].TLS12Probe.GroupClass != cbom.Unknown {
		t.Fatalf("page 2 after retry: %+v, %v", result, err)
	}
	if err := c.InsertCrypto(ctx, id, now.Add(2*time.Second), "cluster", "ns", "project", assets[:1]); err != nil {
		t.Fatal(err)
	}
	result, err = c.QueryCryptoDocument(ctx, id.String(), 1, 50)
	if err != nil || result.Total != 1 || len(result.Data) != 1 || result.Data[0].QuantumClass != cbom.QuantumVulnerable || len(result.Endpoints) != 0 {
		t.Fatalf("replacement with fewer assets: %+v, %v", result, err)
	}
	emptyID := uuid.New()
	if err := c.InsertSBOM(ctx, &models.SBOM{SBOMID: emptyID, IngestedAt: now, SourceFile: "empty.json", SPDXVersion: "CycloneDX-1.6", DocumentName: "empty", CreationDate: now, SHA256Hash: uuid.NewString()}); err != nil {
		t.Fatal(err)
	}
	evidence := cbom.Evidence{Source: &cbom.EvidenceSource{Timestamp: "source-time"}, Endpoints: []cbom.Endpoint{{Ref: "service", DefaultProbe: cbom.TLSProbe{Group: "X25519"}}}}
	if err := c.InsertCrypto(ctx, emptyID, now, "", "", "", nil, evidence); err != nil {
		t.Fatal(err)
	}
	result, err = c.QueryCryptoDocument(ctx, emptyID.String(), 1, 50)
	if err != nil || !result.Inspected || result.Total != 0 || result.Data == nil ||
		result.Source == nil || result.Source.Timestamp != "source-time" || len(result.Endpoints) != 1 ||
		result.Endpoints[0].DefaultProbe.Group != "X25519" {
		t.Fatalf("inspected empty document: %+v, %v", result, err)
	}
	if _, err := c.QueryCryptoDocument(ctx, uuid.NewString(), 1, 50); !errors.Is(err, ErrSBOMNotFound) {
		t.Errorf("unknown SBOM: %v", err)
	}
}

func TestCryptoHistoricalIKESanitizedOnReadIntegration(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	id, generation, now := uuid.New(), uuid.New(), time.Now().UTC()
	if err := c.InsertSBOM(ctx, &models.SBOM{SBOMID: id, IngestedAt: now, SourceFile: "legacy.json", SPDXVersion: "CycloneDX-1.7", DocumentName: "legacy", CreationDate: now, SHA256Hash: uuid.NewString()}); err != nil {
		t.Fatal(err)
	}
	raw := `{"name":"IKE","properties":{"assetType":"protocol","protocolProperties":{"ikev2TransformTypes":{"encr":[{"name":"AES","keyLength":256,"algorithm":"alg","privateKey":"secret"}],"ke":["alg",{"group":31,"algorithm":"alg","secret":"secret"}]}}}}`
	if err := c.Conn.Exec(ctx, `INSERT INTO crypto_assets (ingested_at, sbom_id, generation, asset_index, cluster, namespace, project, name, asset_type, bom_ref, asset_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, now, id, generation, uint32(0), "", "", "", "IKE", "protocol", "", raw); err != nil {
		t.Fatal(err)
	}
	cert := `{"name":"cert","properties":{"assetType":"certificate"},"certificate_evidence":{"serial_number":"A123","sha256_fingerprint":"` + strings.Repeat("AB:", 31) + `AB"}}`
	if err := c.Conn.Exec(ctx, `INSERT INTO crypto_assets (ingested_at, sbom_id, generation, asset_index, cluster, namespace, project, name, asset_type, bom_ref, asset_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, now, id, generation, uint32(1), "", "", "", "cert", "certificate", "", cert); err != nil {
		t.Fatal(err)
	}
	if err := c.Conn.Exec(ctx, `INSERT INTO crypto_documents (ingested_at, sbom_id, generation, cluster, namespace, project, evidence_json) VALUES (?, ?, ?, ?, ?, ?, ?)`, now, id, generation, "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	result, err := c.QueryCryptoDocument(ctx, id.String(), 1, 50)
	if err != nil || len(result.Data) != 2 || result.Data[1].CertificateEvidence == nil || result.Data[1].CertificateEvidence.SerialNumber != "A123" {
		t.Fatalf("read: %+v %v", result, err)
	}
	encoded, err := json.Marshal(result)
	if err != nil || strings.Contains(string(encoded), "secret") || !strings.Contains(string(encoded), `"keyLength":256`) || !strings.Contains(string(encoded), `"group":31`) {
		t.Fatalf("unsafe result: %s (%v)", encoded, err)
	}
}

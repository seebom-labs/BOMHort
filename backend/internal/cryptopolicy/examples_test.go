package cryptopolicy

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
)

func TestExamplePolicies(t *testing.T) {
	tests := []struct {
		file  string
		asset cbom.Asset
		want  string
	}{
		{"nist-131a-review.json", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{ParameterSetIdentifier: "1024"}}}, "warning"},
		{"nist-131a-review.json", cbom.Asset{Name: "RSA", Properties: cbom.CryptoProperties{AssetType: "algorithm", Algorithm: &cbom.AlgorithmProperties{ParameterSetIdentifier: "2048"}}}, "unknown"},
		{"bsi-tls-review.json", cbom.Asset{Properties: cbom.CryptoProperties{AssetType: "protocol", Protocol: &cbom.ProtocolProperties{Type: "tls", Version: "1.0"}}}, "warning"},
		{"bsi-tls-review.json", cbom.Asset{Properties: cbom.CryptoProperties{AssetType: "protocol", Protocol: &cbom.ProtocolProperties{Type: "tls", Version: "1.1"}}}, "warning"},
		{"bsi-tls-review.json", cbom.Asset{Properties: cbom.CryptoProperties{AssetType: "protocol", Protocol: &cbom.ProtocolProperties{Type: "tls", Version: "1.3"}}}, "unknown"},
	}
	for _, tt := range tests {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "crypto-policy", tt.file))
		if err != nil {
			t.Fatal(err)
		}
		policy, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		got := policy.Evaluate(tt.asset, "", "", "", "", time.Now())
		if len(got) != 1 || got[0].Status != tt.want {
			t.Errorf("%s: got %+v, want %s", tt.file, got, tt.want)
		}
	}
}

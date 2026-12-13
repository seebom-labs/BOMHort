package cbom

import "testing"

func TestClassify(t *testing.T) {
	tests := []struct {
		name, assetType string
		want            QuantumClass
	}{
		{"RSA-2048", "algorithm", QuantumVulnerable},
		{"ECDSA", "algorithm", QuantumVulnerable},
		{"ECDHE", "algorithm", QuantumVulnerable},
		{"Ed25519", "algorithm", QuantumVulnerable},
		{"RSASSA-PSS", "algorithm", QuantumVulnerable},
		{"RSA-PSS", "algorithm", QuantumVulnerable},
		{"RSA-OAEP", "algorithm", QuantumVulnerable},
		{"DH-2048", "algorithm", QuantumVulnerable},
		{"SHA1withRSA", "algorithm", QuantumVulnerable},
		{"ECDSA-P256", "algorithm", QuantumVulnerable},
		{"RSA-PKCS1-1.5-SHA256-2048", "algorithm", QuantumVulnerable},
		{"RSA-SHA256", "algorithm", QuantumVulnerable},
		{"secp256r1", "algorithm", QuantumVulnerable},
		{"ECDSA-secp224r1", "algorithm", QuantumVulnerable},
		{"ECDSA-secp256r1", "algorithm", QuantumVulnerable},
		{"ECDSA-secp384r1", "algorithm", QuantumVulnerable},
		{"ECDSA-secp521r1", "algorithm", QuantumVulnerable},
		{"P-384", "algorithm", QuantumVulnerable},
		{"curve25519", "algorithm", QuantumVulnerable},
		{"SHA256withECDSA", "algorithm", QuantumVulnerable},
		{"SHA384withECDSA", "algorithm", QuantumVulnerable},
		{"SHA256withRSA", "algorithm", QuantumVulnerable},
		{"SHA512withRSA", "algorithm", QuantumVulnerable},
		{"RSASSA-PSS with SHA-256", "algorithm", QuantumVulnerable},
		{"ffdhe2048", "algorithm", QuantumVulnerable},
		{"ffdhe3072", "algorithm", QuantumVulnerable},
		{"ML-KEM-768", "algorithm", PostQuantum},
		{"Kyber768", "algorithm", PostQuantum},
		{"ML-DSA-65", "algorithm", PostQuantum},
		{"Falcon-512", "algorithm", PostQuantum},
		{"FN-DSA-1024", "algorithm", PostQuantum},
		{"HQC-192", "algorithm", PostQuantum},
		{"HQC-3", "algorithm", PostQuantum},
		{"BIKE-L1", "algorithm", PostQuantum},
		{"Dilithium3", "algorithm", PostQuantum},
		{"XMSS", "algorithm", PostQuantum},
		{"X-Wing", "algorithm", Hybrid},
		{"HQC-like", "algorithm", Unknown},
		{"SLH-DSA-SHA2-128s", "algorithm", PostQuantum},
		{"X25519MLKEM768", "algorithm", Hybrid},
		{"X25519Kyber768Draft00", "algorithm", Hybrid},
		{"SecP384r1MLKEM1024", "algorithm", Hybrid},
		{"X25519", "protocol", Unknown},
		{"SHA-256", "algorithm", QuantumReduced},
		{"AES-128", "algorithm", QuantumReduced},
		{"AES-128-GCM", "algorithm", QuantumReduced},
		{"AES-256", "algorithm", Unknown},
		{"SHA256withECDSA-like", "algorithm", Unknown},
		{"AES-128-GCM-like", "algorithm", Unknown},
		{"ffdhe2048ish", "algorithm", Unknown},
		{"ML-KEM", "algorithm", Unknown},
		{"RSA-2048-like", "algorithm", Unknown},
	}

	for _, tt := range tests {
		t.Run(tt.name+"/"+tt.assetType, func(t *testing.T) {
			asset := Asset{Name: tt.name, Properties: CryptoProperties{AssetType: tt.assetType}}
			if got := Classify(asset); got != tt.want {
				t.Errorf("Classify() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestClassifyCurve(t *testing.T) {
	tests := []struct {
		name, assetType, curve string
		want                   QuantumClass
	}{
		{"custom", "algorithm", "P-256", QuantumVulnerable},
		{"custom", "algorithm", "secp224r1", QuantumVulnerable},
		{"custom", "algorithm", "unknown", Unknown},
		{"custom", "algorithm", "other/secp256r1", Unknown},
		{"custom", "protocol", "P-256", Unknown},
		{"ML-KEM-768", "algorithm", "P-256", PostQuantum},
		{"SecP384r1MLKEM1024", "algorithm", "P-384", Hybrid},
		{"X-Wing", "algorithm", "P-256", Hybrid},
		{"SECP384R1MLKEM768", "algorithm", "P-384", Unknown},
		{"custom-hybrid", "algorithm", "P-384", Unknown},
		{"custom", "algorithm", "P-384", QuantumVulnerable},
	}
	for _, tt := range tests {
		asset := Asset{Name: tt.name, Properties: CryptoProperties{
			AssetType: tt.assetType, Algorithm: &AlgorithmProperties{Curve: tt.curve},
		}}
		if got := Classify(asset); got != tt.want {
			t.Errorf("%s/%s/%s: got %q, want %q", tt.name, tt.assetType, tt.curve, got, tt.want)
		}
	}
}

func TestClassifyEllipticCurve(t *testing.T) {
	tests := []struct {
		name, assetType, ellipticCurve string
		want                           QuantumClass
	}{
		{"custom", "algorithm", "nist/P-256", QuantumVulnerable},
		{"custom", "algorithm", "secg/secp384r1", QuantumVulnerable},
		{"custom", "algorithm", "other/Curve25519", QuantumVulnerable},
		{"ML-KEM-768", "algorithm", "nist/P-256", PostQuantum},
		{"SECP384R1MLKEM768", "algorithm", "nist/P-384", Unknown},
		{"custom", "algorithm", "other/BLS12-381", Unknown},
		{"custom", "protocol", "nist/P-256", Unknown},
	}
	for _, tt := range tests {
		asset := Asset{Name: tt.name, Properties: CryptoProperties{
			AssetType: tt.assetType, Algorithm: &AlgorithmProperties{EllipticCurve: tt.ellipticCurve},
		}}
		if got := Classify(asset); got != tt.want {
			t.Errorf("%s/%s/%s: got %q, want %q", tt.name, tt.assetType, tt.ellipticCurve, got, tt.want)
		}
	}
}

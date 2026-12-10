package cbom

import "testing"

func TestClassifyTLSProbes(t *testing.T) {
	tests := []struct {
		name                 string
		endpoint             Endpoint
		group, signature     QuantumClass
		group12, signature12 QuantumClass
	}{
		{
			name: "independent roles and probes",
			endpoint: Endpoint{
				DefaultProbe: TLSProbe{Group: "X25519MLKEM768", Signature: "SHA256withECDSA"},
				TLS12Probe:   TLSProbe{Group: "X25519", Signature: "ML-DSA-65"},
			},
			group: Hybrid, signature: QuantumVulnerable, group12: QuantumVulnerable, signature12: PostQuantum,
		},
		{
			name:     "no inference from cipher or accepted groups",
			endpoint: Endpoint{DefaultProbe: TLSProbe{CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, TLS13AcceptedGroups: []string{"X25519MLKEM768"}},
			group:    Unknown, signature: Unknown, group12: Unknown, signature12: Unknown,
		},
		{
			name:     "wrong role and unknown names",
			endpoint: Endpoint{DefaultProbe: TLSProbe{Group: "ML-DSA-65", Signature: "ML-KEM-768"}, TLS12Probe: TLSProbe{Group: "X25519MLKEM999", Signature: "SHA256"}},
			group:    Unknown, signature: Unknown, group12: Unknown, signature12: Unknown,
		},
		{
			name: "duplicate property suppresses only its own role",
			endpoint: Endpoint{
				DefaultProbe:        TLSProbe{Group: "X25519MLKEM768", Signature: "SHA256withECDSA"},
				TLS12Probe:          TLSProbe{Group: "X25519", Signature: "SHA256withECDSA"},
				AmbiguousProperties: []string{"tls:default:group", "tls:tls1.2:signature"},
			},
			group: Unknown, signature: QuantumVulnerable, group12: QuantumVulnerable, signature12: Unknown,
		},
		{
			name:     "ambiguous ref suppresses all",
			endpoint: Endpoint{AmbiguousRef: true, DefaultProbe: TLSProbe{Group: "X25519MLKEM768", Signature: "SHA256withECDSA"}, TLS12Probe: TLSProbe{Group: "X25519", Signature: "ECDSA"}},
			group:    Unknown, signature: Unknown, group12: Unknown, signature12: Unknown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.endpoint.ClassifyProbes()
			if p, q := tt.endpoint.DefaultProbe, tt.endpoint.TLS12Probe; p.GroupClass != tt.group || p.SignatureClass != tt.signature || q.GroupClass != tt.group12 || q.SignatureClass != tt.signature12 {
				t.Fatalf("classes: default %+v tls12 %+v", p, q)
			}
		})
	}
}

func TestTLSRSASignatureSchemes(t *testing.T) {
	for _, name := range []string{
		"rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
		"rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512",
		"rsa_pkcs1_sha1", "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512",
	} {
		if got := classifyProbeName(name, false); got != QuantumVulnerable {
			t.Errorf("%s signature: %s", name, got)
		}
		if got := classifyProbeName(name, true); got != Unknown {
			t.Errorf("%s group: %s", name, got)
		}
	}
	for _, name := range []string{"rsa_pss_rsae_sha999", "rsa_pss_rsae_sha256_extra", "prefix_rsa_pkcs1_sha256", "rsa-pss-rsae-sha256"} {
		if got := classifyProbeName(name, false); got != Unknown {
			t.Errorf("%s: %s", name, got)
		}
	}
}

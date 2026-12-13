package cbom

import (
	"sort"
	"strings"
)

type QuantumClass string

const (
	QuantumVulnerable QuantumClass = "quantum_vulnerable"
	QuantumReduced    QuantumClass = "quantum_reduced"
	PostQuantum       QuantumClass = "pqc"
	Hybrid            QuantumClass = "hybrid"
	Unknown           QuantumClass = "unknown"
)

var namesByClass = map[QuantumClass][]string{
	QuantumVulnerable: {"RSA", "RSA1024", "RSA2048", "RSA3072", "RSA4096", "RSASSAPSS",
		"RSASHA256", "RSAPKCS11.5SHA2562048", "SHA1WITHRSA",
		"DSA", "DH", "DH2048", "DHE", "ECDH", "ECDHE", "ECDSA", "ECDSAP256", "EDDSA", "ED25519", "ED448", "X25519", "X448",
		"SECP224R1", "SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1", "PRIME256V1", "P256", "P384", "P521",
		"ECDSASECP224R1", "ECDSASECP256R1", "ECDSASECP384R1", "ECDSASECP521R1",
		"CURVE25519", "CURVE448", "SHA256WITHECDSA", "SHA384WITHECDSA", "SHA256WITHRSA",
		"SHA512WITHRSA", "RSASSAPSSWITHSHA256", "RSAPSS", "RSAOAEP", "FFDHE2048", "FFDHE3072"},
	QuantumReduced: {"AES128", "AES128GCM", "SHA256"},
	PostQuantum: {"MLKEM512", "MLKEM768", "MLKEM1024", "MLDSA44", "MLDSA65", "MLDSA87",
		"SLHDSASHA2128S", "SLHDSASHA2128F", "SLHDSASHA2192S", "SLHDSASHA2192F",
		"SLHDSASHA2256S", "SLHDSASHA2256F", "SLHDSASHAKE128S", "SLHDSASHAKE128F",
		"SLHDSASHAKE192S", "SLHDSASHAKE192F", "SLHDSASHAKE256S", "SLHDSASHAKE256F",
		"FALCON512", "FALCON1024", "FNDSA512", "FNDSA1024", "HQC128", "HQC192", "HQC256",
		"KYBER512", "KYBER768", "KYBER1024", "DILITHIUM2", "DILITHIUM3", "DILITHIUM5",
		"XMSS", "XMSSMT", "BIKEL1", "BIKEL3", "BIKEL5", "HQC3"},
	Hybrid: {"X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024",
		"X25519KYBER768DRAFT00", "X25519KYBER768", "XWING"},
}

var vulnerableCurves = []string{
	"SECP224R1", "SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1", "PRIME256V1",
	"P256", "P384", "P521", "CURVE25519", "CURVE448", "X25519", "X448",
}

// shortcut: only these explicit family markers suppress curve fallback; extend when adding a PQC family.
var hybridNameMarkers = []string{"HYBRID", "XWING", "MLKEM", "KYBER", "MLDSA", "SLHDSA", "FALCON", "FNDSA", "HQC"}

func normalizeName(name string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", "_", "", " ", "").Replace(name))
}

func looksHybrid(name string) bool {
	for _, marker := range hybridNameMarkers {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

// HybridNameMarkers returns normalized name fragments that identify hybrid-looking algorithms.
func HybridNameMarkers() []string {
	return append([]string(nil), hybridNameMarkers...)
}

// VulnerableCurves returns the explicitly recognized classical curves.
func VulnerableCurves() []string {
	return append([]string(nil), vulnerableCurves...)
}

// KnownNames provides the same normalized names used to classify query results.
// Unknown returns all recognized names, for use as an exclusion.
func KnownNames(class QuantumClass) []string {
	var names []string
	for c, values := range namesByClass {
		if c == class || class == Unknown {
			names = append(names, values...)
		}
	}
	sort.Strings(names)
	return names
}

// Classify identifies explicitly named algorithms, not project-wide readiness.
func Classify(asset Asset) QuantumClass {
	if asset.Properties.AssetType == "algorithm" {
		name := normalizeName(asset.Name)
		for class, names := range namesByClass {
			for _, known := range names {
				if name == known {
					return class
				}
			}
		}
		if asset.Properties.Algorithm != nil && !looksHybrid(name) {
			ellipticCurve := asset.Properties.Algorithm.EllipticCurve
			if slash := strings.LastIndex(ellipticCurve, "/"); slash >= 0 {
				ellipticCurve = ellipticCurve[slash+1:]
			}
			for _, curve := range []string{
				normalizeName(asset.Properties.Algorithm.Curve),
				normalizeName(ellipticCurve),
			} {
				for _, known := range vulnerableCurves {
					if curve == known {
						return QuantumVulnerable
					}
				}
			}
		}
	}
	return Unknown
}

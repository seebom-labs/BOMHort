package cbom

import (
	"strings"
	"unicode"

	json "github.com/goccy/go-json"
	"github.com/seebom-labs/bomhort/backend/internal/sanitize"
)

type Evidence struct {
	Source             *EvidenceSource `json:"source,omitempty"`
	Endpoints          []Endpoint      `json:"endpoints"`
	EndpointsTruncated bool            `json:"endpoints_truncated"`
}

type EvidenceSource struct {
	Timestamp   string   `json:"timestamp"`
	Tools       []string `json:"tools"`
	Description string   `json:"description"`
}

type TLSProbe struct {
	Group          string       `json:"group"`
	Signature      string       `json:"signature"`
	CipherSuite    string       `json:"cipher_suite"`
	GroupClass     QuantumClass `json:"group_class,omitempty"`
	SignatureClass QuantumClass `json:"signature_class,omitempty"`
}

type Endpoint struct {
	Ref                     string   `json:"ref"`
	Name                    string   `json:"name"`
	DefaultProbe            TLSProbe `json:"default_probe"`
	TLS12Probe              TLSProbe `json:"tls12_probe"`
	TLS13AcceptedGroups     []string `json:"tls13_accepted_groups"`
	TLS12AcceptedGroups     []string `json:"tls12_accepted_groups"`
	AmbiguousProperties     []string `json:"ambiguous_properties"`
	AmbiguousRef            bool     `json:"ambiguous_ref"`
	DependencyRefs          []string `json:"dependency_refs"`
	DependencyRefsTruncated bool     `json:"dependency_refs_truncated"`
	DependencyRefsStatus    string   `json:"dependency_refs_status,omitempty"`
}

// ClassifyProbes assesses explicit role-specific probe names, never cipher suites.
// It is applied when reading snapshots so classification updates need no reinspection.
func (e *Endpoint) ClassifyProbes() {
	e.DefaultProbe.GroupClass, e.DefaultProbe.SignatureClass = Unknown, Unknown
	e.TLS12Probe.GroupClass, e.TLS12Probe.SignatureClass = Unknown, Unknown
	if e.AmbiguousRef {
		return
	}
	ambiguous := make(map[string]bool, len(e.AmbiguousProperties))
	for _, name := range e.AmbiguousProperties {
		ambiguous[name] = true
	}
	if !ambiguous["tls:default:group"] {
		e.DefaultProbe.GroupClass = classifyProbeName(e.DefaultProbe.Group, true)
	}
	if !ambiguous["tls:default:signature"] {
		e.DefaultProbe.SignatureClass = classifyProbeName(e.DefaultProbe.Signature, false)
	}
	if !ambiguous["tls:tls1.2:group"] {
		e.TLS12Probe.GroupClass = classifyProbeName(e.TLS12Probe.Group, true)
	}
	if !ambiguous["tls:tls1.2:signature"] {
		e.TLS12Probe.SignatureClass = classifyProbeName(e.TLS12Probe.Signature, false)
	}
}

func classifyProbeName(name string, group bool) QuantumClass {
	if !group {
		switch strings.ToLower(name) {
		case "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
			"rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512",
			"rsa_pkcs1_sha1", "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512":
			return QuantumVulnerable
		}
	}
	n := normalizeName(name)
	if group {
		switch n {
		case "DH", "DHE", "ECDH", "ECDHE", "X25519", "X448", "CURVE25519", "CURVE448",
			"SECP224R1", "SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1", "PRIME256V1", "P256", "P384", "P521",
			"FFDHE2048", "FFDHE3072", "MLKEM512", "MLKEM768", "MLKEM1024", "HQC128", "HQC192", "HQC256",
			"X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024":
			return Classify(Asset{Name: name, Properties: CryptoProperties{AssetType: "algorithm"}})
		}
	} else {
		switch n {
		case "RSA", "RSA1024", "RSA2048", "RSA3072", "RSA4096", "RSASSAPSS", "DSA", "ECDSA", "EDDSA", "ED25519", "ED448",
			"ECDSASECP224R1", "ECDSASECP256R1", "ECDSASECP384R1", "ECDSASECP521R1",
			"SHA256WITHECDSA", "SHA384WITHECDSA", "SHA256WITHRSA", "RSASSAPSSWITHSHA256",
			"MLDSA44", "MLDSA65", "MLDSA87", "SLHDSASHA2128S", "SLHDSASHA2128F",
			"SLHDSASHA2192S", "SLHDSASHA2192F", "SLHDSASHA2256S", "SLHDSASHA2256F",
			"SLHDSASHAKE128S", "SLHDSASHAKE128F", "SLHDSASHAKE192S", "SLHDSASHAKE192F",
			"SLHDSASHAKE256S", "SLHDSASHAKE256F", "FALCON512", "FALCON1024", "FNDSA512", "FNDSA1024":
			return Classify(Asset{Name: name, Properties: CryptoProperties{AssetType: "algorithm"}})
		}
	}
	return Unknown
}

// extractEvidence copies only known scanner properties, never arbitrary properties.
func extractEvidence(doc document, counts map[string]int, endpointRefs map[string]bool) Evidence {
	evidence := Evidence{Endpoints: []Endpoint{}}
	evidenceBytes := 0
	description := ""
	if doc.Metadata.Component != nil {
		_ = json.Unmarshal(doc.Metadata.Component.Description, &description)
	}
	var tools struct {
		Components []struct {
			Name string `json:"name"`
		} `json:"components"`
	}
	if json.Unmarshal(doc.Metadata.Tools, &tools) != nil {
		var legacy []struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(doc.Metadata.Tools, &legacy) == nil {
			tools.Components = legacy
		}
	}
	names := make([]string, 0, len(tools.Components))
	for _, tool := range tools.Components {
		names = append(names, tool.Name)
	}
	evidence.Source = SourceEvidence(doc.Metadata.Timestamp, description, names)
	deps := make(map[string][]string)
	reportedDeps := make(map[string]bool)
	incompleteDeps := make(map[string]bool)
	for _, dep := range doc.Dependencies {
		if endpointRefs[dep.Ref] && counts[dep.Ref] == 1 {
			reportedDeps[dep.Ref] = true
			if dep.DependsOn == nil {
				incompleteDeps[dep.Ref] = true
			}
			deps[dep.Ref] = append(deps[dep.Ref], dep.DependsOn...)
		}
	}
	var visit func(component)
	visit = func(c component) {
		if c.Type == "application" && len(c.TLSProperties) != 0 {
			endpoint := Endpoint{
				Ref: c.Ref, Name: sanitize.LogParamLimit(c.Name, 1024),
				TLS13AcceptedGroups: []string{}, TLS12AcceptedGroups: []string{},
				AmbiguousProperties: []string{}, DependencyRefs: []string{},
				AmbiguousRef:         !validRef(c.Ref) || counts[c.Ref] != 1,
				DependencyRefsStatus: "unreported",
			}
			if !validRef(endpoint.Ref) {
				endpoint.Ref = ""
			}
			known := map[string][]string{}
			var properties []json.RawMessage
			_ = json.Unmarshal(c.TLSProperties, &properties)
			for _, raw := range properties {
				var property struct {
					Name  string          `json:"name"`
					Value json.RawMessage `json:"value"`
				}
				if json.Unmarshal(raw, &property) != nil {
					continue
				}
				switch property.Name {
				case "tls:default:group", "tls:default:signature", "tls:default:cipher-suite",
					"tls:tls1.2:group", "tls:tls1.2:signature", "tls:tls1.2:cipher-suite",
					"tls:tls1.2:accepted-groups", "tls:tls1.3:accepted-groups":
					if len(known[property.Name]) < 2 {
						var value string
						if json.Unmarshal(property.Value, &value) != nil {
							value = ""
						}
						known[property.Name] = append(known[property.Name], value)
					}
				}
			}
			if len(known) > 0 {
				// Fixed order makes ambiguity stable without trusting property order.
				for _, name := range []string{"tls:default:group", "tls:default:signature", "tls:default:cipher-suite",
					"tls:tls1.2:group", "tls:tls1.2:signature", "tls:tls1.2:cipher-suite",
					"tls:tls1.2:accepted-groups", "tls:tls1.3:accepted-groups"} {
					values := known[name]
					if len(values) == 0 {
						continue
					}
					groups := strings.HasSuffix(name, ":accepted-groups")
					if len(values) != 1 || !validTLSValue(values[0], groups) {
						endpoint.AmbiguousProperties = append(endpoint.AmbiguousProperties, name)
						continue
					}
					switch name {
					case "tls:default:group":
						endpoint.DefaultProbe.Group = values[0]
					case "tls:default:signature":
						endpoint.DefaultProbe.Signature = values[0]
					case "tls:default:cipher-suite":
						endpoint.DefaultProbe.CipherSuite = values[0]
					case "tls:tls1.2:group":
						endpoint.TLS12Probe.Group = values[0]
					case "tls:tls1.2:signature":
						endpoint.TLS12Probe.Signature = values[0]
					case "tls:tls1.2:cipher-suite":
						endpoint.TLS12Probe.CipherSuite = values[0]
					case "tls:tls1.2:accepted-groups":
						endpoint.TLS12AcceptedGroups = strings.Fields(values[0])
					case "tls:tls1.3:accepted-groups":
						endpoint.TLS13AcceptedGroups = strings.Fields(values[0])
					}
				}
				if endpoint.AmbiguousRef {
					endpoint.DependencyRefsStatus = "incomplete"
				} else if reportedDeps[c.Ref] {
					endpoint.DependencyRefsStatus = "complete"
					if incompleteDeps[c.Ref] {
						endpoint.DependencyRefsStatus = "incomplete"
					}
					seen := map[string]bool{}
					for _, ref := range deps[c.Ref] {
						if !validRef(ref) || counts[ref] != 1 {
							endpoint.DependencyRefsStatus = "incomplete"
							continue
						}
						if seen[ref] {
							continue
						}
						seen[ref] = true
						if len(endpoint.DependencyRefs) == 256 {
							endpoint.DependencyRefsTruncated = true
							endpoint.DependencyRefsStatus = "incomplete"
							break
						}
						endpoint.DependencyRefs = append(endpoint.DependencyRefs, ref)
					}
				}
				raw, err := json.Marshal(endpoint)
				if err == nil && len(evidence.Endpoints) < 1000 && evidenceBytes+len(raw) <= 4<<20 {
					evidence.Endpoints = append(evidence.Endpoints, endpoint)
					evidenceBytes += len(raw)
				} else {
					evidence.EndpointsTruncated = true
				}
			}
		}
		for _, child := range c.Components {
			visit(child)
		}
	}
	if doc.Metadata.Component != nil {
		visit(*doc.Metadata.Component)
	}
	for _, c := range doc.Components {
		visit(c)
	}
	return evidence
}

// SourceEvidence sanitizes the document metadata shared by both parsers.
func SourceEvidence(timestamp, description string, tools []string) *EvidenceSource {
	source := &EvidenceSource{
		Timestamp:   sanitize.LogParamLimit(timestamp, 128),
		Description: sanitize.LogParamLimit(description, 4096),
		Tools:       []string{},
	}
	for _, tool := range tools {
		if len(source.Tools) == 32 {
			break
		}
		if name := sanitize.LogParamLimit(tool, 256); name != "" {
			source.Tools = append(source.Tools, name)
		}
	}
	if source.Timestamp == "" && source.Description == "" && len(source.Tools) == 0 {
		return nil
	}
	return source
}

func validTLSValue(value string, groups bool) bool {
	if len(value) == 0 || len(value) > 4096 {
		return false
	}
	parts := strings.Fields(value)
	if len(parts) == 0 || len(parts) > 128 || (!groups && len(parts) != 1) {
		return false
	}
	for _, r := range value {
		if r > unicode.MaxASCII || !(unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._/+:-", r) || (groups && r == ' ')) {
			return false
		}
	}
	for _, part := range parts {
		if len(part) > 256 {
			return false
		}
	}
	return true
}

func validRef(ref string) bool {
	if ref == "" || len(ref) > 1024 {
		return false
	}
	for _, r := range ref {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

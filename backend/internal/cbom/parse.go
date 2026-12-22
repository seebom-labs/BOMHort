// Package cbom extracts cryptographic assets declared in CycloneDX JSON.
package cbom

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	json "github.com/goccy/go-json"
)

// Asset is a cryptographic asset and the document-local references to it.
type Asset struct {
	Ref                         string               `json:"ref"`
	Name                        string               `json:"name"`
	Properties                  CryptoProperties     `json:"properties"`
	UsedByRefs                  []string             `json:"used_by_refs"`
	UsedByComponents            []ComponentRef       `json:"used_by_components,omitempty"`
	UsedByTruncated             bool                 `json:"used_by_truncated,omitempty"`
	SignatureAlgorithm          string               `json:"signature_algorithm,omitempty"`
	SignatureAlgorithmTruncated bool                 `json:"signature_algorithm_truncated,omitempty"`
	SuiteIndicators             []SuiteIndicator     `json:"suite_indicators,omitempty"`
	CertificateEvidence         *CertificateEvidence `json:"certificate_evidence,omitempty"`
}

type SuiteIndicator struct {
	Name           string         `json:"name"`
	Classes        []QuantumClass `json:"classes"`
	UnresolvedRefs int            `json:"unresolved_refs"`
}

type ComponentRef struct {
	Ref  string `json:"ref"`
	Name string `json:"name"`
}

// CryptoProperties contains metadata, not cryptographic key material.
type CryptoProperties struct {
	AssetType       string                 `json:"assetType"`
	OID             string                 `json:"oid"`
	Algorithm       *AlgorithmProperties   `json:"algorithmProperties"`
	Certificate     *CertificateProperties `json:"certificateProperties"`
	Protocol        *ProtocolProperties    `json:"protocolProperties"`
	RelatedMaterial *MaterialProperties    `json:"relatedCryptoMaterialProperties"`
}

// UnmarshalJSON keeps every section that decodes on its own, so one
// nonconforming field cannot reject the whole document.
func (p *CryptoProperties) UnmarshalJSON(data []byte) error {
	type plain CryptoProperties
	var full plain
	if json.Unmarshal(data, &full) == nil {
		*p = CryptoProperties(full)
		return nil
	}
	var parts map[string]json.RawMessage
	if err := json.Unmarshal(data, &parts); err != nil {
		return err
	}
	*p = CryptoProperties{}
	_ = json.Unmarshal(parts["assetType"], &p.AssetType)
	_ = json.Unmarshal(parts["oid"], &p.OID)
	_ = json.Unmarshal(parts["algorithmProperties"], &p.Algorithm)
	_ = json.Unmarshal(parts["certificateProperties"], &p.Certificate)
	_ = json.Unmarshal(parts["protocolProperties"], &p.Protocol)
	_ = json.Unmarshal(parts["relatedCryptoMaterialProperties"], &p.RelatedMaterial)
	return nil
}

type AlgorithmProperties struct {
	Primitive                string   `json:"primitive"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier"`
	Curve                    string   `json:"curve"`
	EllipticCurve            string   `json:"ellipticCurve"`
	ExecutionEnvironment     string   `json:"executionEnvironment"`
	ImplementationPlatform   string   `json:"implementationPlatform"`
	CertificationLevel       []string `json:"certificationLevel"`
	Mode                     string   `json:"mode"`
	Padding                  string   `json:"padding"`
	CryptoFunctions          []string `json:"cryptoFunctions"`
	ClassicalSecurityLevel   *int     `json:"classicalSecurityLevel"`
	NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel"`
}

func (a *AlgorithmProperties) UnmarshalJSON(data []byte) error {
	type plain AlgorithmProperties
	var wire struct {
		*plain
		ParameterSetIdentifier   json.RawMessage `json:"parameterSetIdentifier"`
		CertificationLevel       json.RawMessage `json:"certificationLevel"`
		ClassicalSecurityLevel   json.RawMessage `json:"classicalSecurityLevel"`
		NISTQuantumSecurityLevel json.RawMessage `json:"nistQuantumSecurityLevel"`
		CryptoFunctions          json.RawMessage `json:"cryptoFunctions"`
	}
	wire.plain = (*plain)(a)
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	a.ParameterSetIdentifier = rawScalarText(wire.ParameterSetIdentifier)
	a.CertificationLevel = nil
	if len(wire.CertificationLevel) != 0 && string(wire.CertificationLevel) != "null" {
		var values []string
		if json.Unmarshal(wire.CertificationLevel, &values) == nil {
			a.CertificationLevel = values
		} else {
			var value string
			if json.Unmarshal(wire.CertificationLevel, &value) == nil {
				a.CertificationLevel = []string{value}
			}
		}
	}
	a.CryptoFunctions = rawStringList(wire.CryptoFunctions)
	a.ClassicalSecurityLevel = nil
	a.ClassicalSecurityLevel = rawInt(wire.ClassicalSecurityLevel)
	a.NISTQuantumSecurityLevel = rawInt(wire.NISTQuantumSecurityLevel)
	return nil
}

func rawScalarText(raw json.RawMessage) string {
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" {
		return ""
	}
	if strings.HasPrefix(text, `"`) {
		var value string
		if json.Unmarshal(raw, &value) == nil {
			return value
		}
		return ""
	}
	if text[0] == '-' || text[0] >= '0' && text[0] <= '9' {
		return text
	}
	return ""
}

func rawInt(raw json.RawMessage) *int {
	value, err := strconv.Atoi(rawScalarText(raw))
	if err != nil {
		return nil
	}
	return &value
}

func rawStringList(raw json.RawMessage) []string {
	var values []string
	if json.Unmarshal(raw, &values) == nil {
		return values
	}
	var value string
	if json.Unmarshal(raw, &value) == nil {
		return []string{value}
	}
	return nil
}

type CertificateProperties struct {
	SubjectName                string                      `json:"subjectName"`
	IssuerName                 string                      `json:"issuerName"`
	NotValidBefore             string                      `json:"notValidBefore"`
	NotValidAfter              string                      `json:"notValidAfter"`
	SignatureAlgorithmRef      string                      `json:"signatureAlgorithmRef"`
	SubjectPublicKeyRef        string                      `json:"subjectPublicKeyRef"`
	CertificateFormat          string                      `json:"certificateFormat"`
	RelatedCryptographicAssets []RelatedCryptographicAsset `json:"relatedCryptographicAssets,omitempty"`
	schemaSerial               string
	schemaFingerprint          *CertificateFingerprint
}

type ProtocolProperties struct {
	Type                       string                      `json:"type"`
	Version                    string                      `json:"version"`
	CipherSuites               []CipherSuite               `json:"cipherSuites"`
	CryptoRefArray             []string                    `json:"cryptoRefArray"`
	IKEv2TransformTypes        *IKEv2Transforms            `json:"ikev2TransformTypes"`
	RelatedCryptographicAssets []RelatedCryptographicAsset `json:"relatedCryptographicAssets,omitempty"`
}

func (p *ProtocolProperties) UnmarshalJSON(data []byte) error {
	type plain ProtocolProperties
	var wire struct {
		*plain
		Version json.RawMessage `json:"version"`
	}
	wire.plain = (*plain)(p)
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	p.Version = rawScalarText(wire.Version)
	return nil
}

type IKEv2Transforms struct {
	Encryption              ikeEntries[ikeEncryption] `json:"encr"`
	PRF                     ikeEntries[ikeNamed]      `json:"prf"`
	Integrity               ikeEntries[ikeNamed]      `json:"integ"`
	KeyExchange             ikeEntries[ikeExchange]   `json:"ke"`
	Authentication          ikeEntries[ikeNamed]      `json:"auth"`
	ExtendedSequenceNumbers *bool                     `json:"esn"`
}

type ikeNamed struct {
	Name      *string `json:"name,omitempty"`
	Algorithm *string `json:"algorithm,omitempty"`
}
type ikeEncryption struct {
	ikeNamed
	KeyLength *int `json:"keyLength,omitempty"`
}
type ikeExchange struct {
	Group     *int    `json:"group,omitempty"`
	Algorithm *string `json:"algorithm,omitempty"`
}
type ikeEntry[T any] struct {
	ref    *string
	object *T
}
type ikeEntries[T any] []ikeEntry[T]

func (entries *ikeEntries[T]) UnmarshalJSON(raw []byte) error {
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil {
		// Older snapshots could contain arbitrary non-array values.
		*entries = nil
		return nil
	}
	if values == nil {
		*entries = nil
	} else {
		*entries = make(ikeEntries[T], 0, len(values))
	}
	for _, value := range values {
		var ref string
		if len(value) > 0 && value[0] == '"' && json.Unmarshal(value, &ref) == nil {
			*entries = append(*entries, ikeEntry[T]{ref: &ref})
		} else if len(value) > 0 && value[0] == '{' {
			var object T
			if json.Unmarshal(value, &object) == nil {
				*entries = append(*entries, ikeEntry[T]{object: &object})
			}
		}
	}
	return nil
}

func (entry ikeEntry[T]) MarshalJSON() ([]byte, error) {
	if entry.ref != nil {
		return json.Marshal(*entry.ref)
	}
	return json.Marshal(entry.object)
}

func (i *IKEv2Transforms) algorithmRefs() []string {
	var refs []string
	for _, e := range i.Encryption {
		if e.ref != nil {
			refs = append(refs, *e.ref)
		} else if e.object != nil && e.object.Algorithm != nil {
			refs = append(refs, *e.object.Algorithm)
		}
	}
	for _, entries := range []ikeEntries[ikeNamed]{i.PRF, i.Integrity, i.Authentication} {
		for _, e := range entries {
			if e.ref != nil {
				refs = append(refs, *e.ref)
			} else if e.object != nil && e.object.Algorithm != nil {
				refs = append(refs, *e.object.Algorithm)
			}
		}
	}
	for _, e := range i.KeyExchange {
		if e.ref != nil {
			refs = append(refs, *e.ref)
		} else if e.object != nil && e.object.Algorithm != nil {
			refs = append(refs, *e.object.Algorithm)
		}
	}
	return refs
}

type CipherSuite struct {
	Name        string   `json:"name"`
	Algorithms  []string `json:"algorithms"`
	Identifiers []string `json:"identifiers"`
}

func (c *CipherSuite) UnmarshalJSON(data []byte) error {
	type plain CipherSuite
	var wire struct {
		*plain
		Algorithms json.RawMessage `json:"algorithms"`
	}
	wire.plain = (*plain)(c)
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	c.Algorithms = rawStringList(wire.Algorithms)
	return nil
}

type MaterialProperties struct {
	Type                       string                      `json:"type"`
	State                      string                      `json:"state"`
	AlgorithmRef               string                      `json:"algorithmRef"`
	Size                       *int                        `json:"size"`
	CreationDate               string                      `json:"creationDate"`
	ExpirationDate             string                      `json:"expirationDate"`
	SecuredBy                  *MaterialSecurity           `json:"securedBy"`
	RelatedCryptographicAssets []RelatedCryptographicAsset `json:"relatedCryptographicAssets,omitempty"`
}

func (m *MaterialProperties) UnmarshalJSON(data []byte) error {
	type plain MaterialProperties
	var wire struct {
		*plain
		Size json.RawMessage `json:"size"`
	}
	wire.plain = (*plain)(m)
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	m.Size = rawInt(wire.Size)
	return nil
}

type RelatedCryptographicAsset struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

type MaterialSecurity struct {
	Mechanism    string `json:"mechanism"`
	AlgorithmRef string `json:"algorithmRef"`
}

type component struct {
	Type          string            `json:"type"`
	Ref           string            `json:"bom-ref"`
	Name          string            `json:"name"`
	Description   json.RawMessage   `json:"description"`
	Properties    *CryptoProperties `json:"cryptoProperties"`
	TLSProperties json.RawMessage   `json:"properties"`
	Components    []component       `json:"components"`
}

type document struct {
	BomFormat  string      `json:"bomFormat"`
	Components []component `json:"components"`
	Metadata   struct {
		Component *component      `json:"component"`
		Timestamp string          `json:"timestamp"`
		Tools     json.RawMessage `json:"tools"`
	} `json:"metadata"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
		Provides  []string `json:"provides"`
	} `json:"dependencies"`
}

// Extract returns only declared crypto assets. Missing cryptoProperties are
// retained as unknown rather than being mistaken for an absence of crypto.
func Extract(r io.Reader) ([]Asset, error) {
	assets, _, err := ExtractDocument(r)
	return assets, err
}

// ExtractDocument returns crypto assets and explicitly reported TLS evidence.
func ExtractDocument(r io.Reader) ([]Asset, Evidence, error) {
	var doc document
	decoder := json.NewDecoder(r)
	if err := decoder.Decode(&doc); err != nil {
		return nil, Evidence{}, fmt.Errorf("decode CycloneDX: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, Evidence{}, fmt.Errorf("decode CycloneDX: unexpected second JSON value")
		}
		return nil, Evidence{}, fmt.Errorf("decode CycloneDX trailing data: %w", err)
	}
	if doc.BomFormat != "CycloneDX" {
		return nil, Evidence{}, fmt.Errorf("not a CycloneDX document (bomFormat=%q)", doc.BomFormat)
	}

	var assets []Asset
	var endpointRefs map[string]bool
	var visit func(component)
	visit = func(c component) {
		if c.Type == "cryptographic-asset" {
			asset := Asset{Ref: c.Ref, Name: c.Name}
			if c.Properties != nil {
				asset.Properties = *c.Properties
			}
			if asset.Properties.AssetType == "certificate" {
				asset.CertificateEvidence = extractCertificateEvidence(c.TLSProperties, asset.Properties.Certificate)
			}
			assets = append(assets, asset)
		} else if c.Type == "application" && len(c.TLSProperties) != 0 && c.Ref != "" {
			if endpointRefs == nil {
				endpointRefs = make(map[string]bool)
			}
			endpointRefs[c.Ref] = true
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
	refCounts := make(map[string]int)
	refNames := make(map[string]string)
	if len(assets) != 0 || len(endpointRefs) != 0 {
		var countRefs func(component)
		countRefs = func(c component) {
			if c.Ref != "" {
				refCounts[c.Ref]++
				refNames[c.Ref] = c.Name
			}
			for _, child := range c.Components {
				countRefs(child)
			}
		}
		if doc.Metadata.Component != nil {
			countRefs(*doc.Metadata.Component)
		}
		for _, c := range doc.Components {
			countRefs(c)
		}
	}
	byRef := make(map[string][]int)
	type reference struct {
		index  int
		source string
	}
	seen := make(map[reference]bool)
	const maxUsedByPerAsset = 128
	const maxUsedByDocument = 4096
	const maxUsedByRefBytes = 1024
	const maxUsedByNameBytes = 512
	const maxCopiedAssetStringBytes = 512
	totalUsedBy := 0
	addUsedBy := func(index int, ref string) bool {
		if len(ref) > maxUsedByRefBytes || len(assets[index].UsedByRefs) >= maxUsedByPerAsset || totalUsedBy >= maxUsedByDocument {
			assets[index].UsedByTruncated = true
			return false
		}
		assets[index].UsedByRefs = append(assets[index].UsedByRefs, ref)
		totalUsedBy++
		return true
	}
	for i, asset := range assets {
		if asset.Ref != "" {
			byRef[asset.Ref] = append(byRef[asset.Ref], i)
		}
	}
	for _, dep := range doc.Dependencies {
		if dep.Ref == "" || refCounts[dep.Ref] > 1 {
			continue
		}
		for _, refs := range [][]string{dep.DependsOn, dep.Provides} {
			for _, ref := range refs {
				if ref == "" || refCounts[ref] > 1 {
					continue
				}
				for _, i := range byRef[ref] {
					key := reference{i, dep.Ref}
					if !seen[key] && addUsedBy(i, dep.Ref) {
						seen[key] = true
					}
				}
			}
		}
	}
	// Crypto properties can refer to algorithms without a dependency edge.
	for _, source := range assets {
		if source.Ref == "" || refCounts[source.Ref] > 1 {
			continue
		}
		var refs []string
		if cert := source.Properties.Certificate; cert != nil {
			refs = append(refs, cert.SignatureAlgorithmRef, cert.SubjectPublicKeyRef)
			refs = appendRelatedCryptographicAssetRefs(refs, cert.RelatedCryptographicAssets)
		}
		if material := source.Properties.RelatedMaterial; material != nil {
			refs = append(refs, material.AlgorithmRef)
			refs = appendRelatedCryptographicAssetRefs(refs, material.RelatedCryptographicAssets)
			if material.SecuredBy != nil {
				refs = append(refs, material.SecuredBy.AlgorithmRef)
			}
		}
		if protocol := source.Properties.Protocol; protocol != nil {
			refs = append(refs, protocol.CryptoRefArray...)
			refs = appendRelatedCryptographicAssetRefs(refs, protocol.RelatedCryptographicAssets)
			for _, suite := range protocol.CipherSuites {
				refs = append(refs, suite.Algorithms...)
			}
			if ike := protocol.IKEv2TransformTypes; ike != nil {
				refs = append(refs, ike.algorithmRefs()...)
			}
		}
		for _, ref := range refs {
			if ref == "" || refCounts[ref] > 1 {
				continue
			}
			for _, i := range byRef[ref] {
				key := reference{i, source.Ref}
				if !seen[key] && addUsedBy(i, source.Ref) {
					seen[key] = true
				}
			}
		}
	}
	for i := range assets {
		if protocol := assets[i].Properties.Protocol; assets[i].Properties.AssetType == "protocol" && protocol != nil {
			for _, suite := range protocol.CipherSuites {
				indicator := SuiteIndicator{Name: suite.Name, Classes: []QuantumClass{}}
				present := make(map[QuantumClass]bool)
				for _, ref := range suite.Algorithms {
					if ref == "" || refCounts[ref] != 1 || len(byRef[ref]) != 1 || assets[byRef[ref][0]].Properties.AssetType != "algorithm" {
						indicator.UnresolvedRefs++
						continue
					}
					class := Classify(assets[byRef[ref][0]])
					if class == Unknown {
						indicator.UnresolvedRefs++
					} else {
						present[class] = true
					}
				}
				for _, class := range []QuantumClass{QuantumVulnerable, QuantumReduced, PostQuantum, Hybrid} {
					if present[class] {
						indicator.Classes = append(indicator.Classes, class)
					}
				}
				assets[i].SuiteIndicators = append(assets[i].SuiteIndicators, indicator)
			}
		}
		if cert := assets[i].Properties.Certificate; cert != nil && cert.SignatureAlgorithmRef != "" &&
			refCounts[cert.SignatureAlgorithmRef] == 1 && len(byRef[cert.SignatureAlgorithmRef]) == 1 {
			algorithm := assets[byRef[cert.SignatureAlgorithmRef][0]]
			if algorithm.Properties.AssetType == "algorithm" {
				name := algorithm.Name
				if len(name) > maxCopiedAssetStringBytes {
					name = truncateUTF8(name, maxCopiedAssetStringBytes)
					assets[i].SignatureAlgorithmTruncated = true
				}
				assets[i].SignatureAlgorithm = name
			}
		}
		for _, ref := range assets[i].UsedByRefs {
			if refCounts[ref] == 1 && refNames[ref] != "" {
				name := refNames[ref]
				if len(name) > maxUsedByNameBytes {
					name = truncateUTF8(name, maxUsedByNameBytes)
					assets[i].UsedByTruncated = true
				}
				assets[i].UsedByComponents = append(assets[i].UsedByComponents, ComponentRef{Ref: ref, Name: name})
			}
		}

	}
	return assets, extractEvidence(doc, refCounts, endpointRefs), nil
}

func truncateUTF8(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end]
}

func appendRelatedCryptographicAssetRefs(refs []string, related []RelatedCryptographicAsset) []string {
	for _, asset := range related {
		refs = append(refs, asset.Ref)
	}
	return refs
}

// Package cbom extracts cryptographic assets declared in CycloneDX JSON.
package cbom

import (
	"fmt"
	"io"

	json "github.com/goccy/go-json"
)

// Asset is a cryptographic asset and the document-local references to it.
type Asset struct {
	Ref                string           `json:"ref"`
	Name               string           `json:"name"`
	Properties         CryptoProperties `json:"properties"`
	UsedByRefs         []string         `json:"used_by_refs"`
	UsedByComponents   []ComponentRef   `json:"used_by_components,omitempty"`
	SignatureAlgorithm string           `json:"signature_algorithm,omitempty"`
	SuiteIndicators    []SuiteIndicator `json:"suite_indicators,omitempty"`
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

type CertificateProperties struct {
	SubjectName                string                      `json:"subjectName"`
	IssuerName                 string                      `json:"issuerName"`
	NotValidBefore             string                      `json:"notValidBefore"`
	NotValidAfter              string                      `json:"notValidAfter"`
	SignatureAlgorithmRef      string                      `json:"signatureAlgorithmRef"`
	SubjectPublicKeyRef        string                      `json:"subjectPublicKeyRef"`
	CertificateFormat          string                      `json:"certificateFormat"`
	RelatedCryptographicAssets []RelatedCryptographicAsset `json:"relatedCryptographicAssets,omitempty"`
}

type ProtocolProperties struct {
	Type                       string                      `json:"type"`
	Version                    string                      `json:"version"`
	CipherSuites               []CipherSuite               `json:"cipherSuites"`
	CryptoRefArray             []string                    `json:"cryptoRefArray"`
	IKEv2TransformTypes        *IKEv2Transforms            `json:"ikev2TransformTypes"`
	RelatedCryptographicAssets []RelatedCryptographicAsset `json:"relatedCryptographicAssets,omitempty"`
}

type IKEv2Transforms struct {
	Encryption              json.RawMessage `json:"encr"`
	PRF                     json.RawMessage `json:"prf"`
	Integrity               json.RawMessage `json:"integ"`
	KeyExchange             json.RawMessage `json:"ke"`
	Authentication          json.RawMessage `json:"auth"`
	ExtendedSequenceNumbers *bool           `json:"esn"`
}

func (i *IKEv2Transforms) algorithmRefs() []string {
	var refs []string
	for _, field := range []json.RawMessage{i.Encryption, i.PRF, i.Integrity, i.KeyExchange, i.Authentication} {
		var entries []json.RawMessage
		if err := json.Unmarshal(field, &entries); err != nil {
			continue
		}
		for _, entry := range entries {
			var ref string
			if err := json.Unmarshal(entry, &ref); err == nil {
				refs = append(refs, ref)
				continue
			}
			var transform struct {
				Algorithm string `json:"algorithm"`
			}
			if err := json.Unmarshal(entry, &transform); err == nil {
				refs = append(refs, transform.Algorithm)
			}
		}
	}
	return refs
}

type CipherSuite struct {
	Name        string   `json:"name"`
	Algorithms  []string `json:"algorithms"`
	Identifiers []string `json:"identifiers"`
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
	Description   string            `json:"description"`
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

	refCounts := make(map[string]int)
	refNames := make(map[string]string)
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

	usedBy := make(map[string][]string)
	usedBySeen := make(map[string]map[string]bool)
	for _, dep := range doc.Dependencies {
		if dep.Ref == "" || refCounts[dep.Ref] > 1 {
			continue
		}
		for _, ref := range dep.DependsOn {
			if ref != "" && refCounts[ref] <= 1 {
				if usedBySeen[ref] == nil {
					usedBySeen[ref] = make(map[string]bool)
				}
				if usedBySeen[ref][dep.Ref] {
					continue
				}
				usedBySeen[ref][dep.Ref] = true
				usedBy[ref] = append(usedBy[ref], dep.Ref)
			}
		}
	}

	var assets []Asset
	var visit func(component)
	visit = func(c component) {
		if c.Type == "cryptographic-asset" {
			asset := Asset{Ref: c.Ref, Name: c.Name}
			if c.Properties != nil {
				asset.Properties = *c.Properties
			}
			if c.Ref != "" {
				asset.UsedByRefs = usedBy[c.Ref]
			}
			assets = append(assets, asset)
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
	byRef := make(map[string][]int)
	type reference struct {
		index  int
		source string
	}
	seen := make(map[reference]bool)
	for i, asset := range assets {
		if asset.Ref != "" {
			byRef[asset.Ref] = append(byRef[asset.Ref], i)
		}
		for _, source := range asset.UsedByRefs {
			seen[reference{i, source}] = true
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
				if !seen[key] {
					assets[i].UsedByRefs = append(assets[i].UsedByRefs, source.Ref)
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
				assets[i].SignatureAlgorithm = algorithm.Name
			}
		}
		for _, ref := range assets[i].UsedByRefs {
			if refCounts[ref] == 1 && refNames[ref] != "" {
				assets[i].UsedByComponents = append(assets[i].UsedByComponents, ComponentRef{Ref: ref, Name: refNames[ref]})
			}
		}
	}
	return assets, extractEvidence(doc, refCounts), nil
}

func appendRelatedCryptographicAssetRefs(refs []string, related []RelatedCryptographicAsset) []string {
	for _, asset := range related {
		refs = append(refs, asset.Ref)
	}
	return refs
}

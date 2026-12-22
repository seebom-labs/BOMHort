// Package cryptopolicy evaluates operator-supplied rules against declared assets.
package cryptopolicy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
)

type Policy struct {
	Rules      []Rule      `json:"rules"`
	Exceptions []Exception `json:"exceptions"`
}

type Rule struct {
	ID                 string    `json:"id"`
	AssetType          string    `json:"asset_type"`
	Name               string    `json:"name,omitempty"`
	Primitive          string    `json:"primitive,omitempty"`
	ParameterSet       string    `json:"parameter_set,omitempty"`
	ParameterSetBelow  *uint64   `json:"parameter_set_below,omitempty"`
	Curve              string    `json:"curve,omitempty"`
	Mode               string    `json:"mode,omitempty"`
	ProtocolType       string    `json:"protocol_type,omitempty"`
	Version            string    `json:"version,omitempty"`
	VersionBelow       string    `json:"version_below,omitempty"`
	MaterialType       string    `json:"material_type,omitempty"`
	MinSize            *int      `json:"min_size,omitempty"`
	MaxSize            *int      `json:"max_size,omitempty"`
	ExpiresWithinDays  *uint32   `json:"expires_within_days,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm,omitempty"`
	Action             string    `json:"action"`
	Sunset             time.Time `json:"sunset,omitempty"`
}

type Exception struct {
	RuleID    string    `json:"rule_id"`
	Project   string    `json:"project"`
	Cluster   *string   `json:"cluster"`
	Namespace *string   `json:"namespace"`
	SBOMID    string    `json:"sbom_id,omitempty"`
	Reason    string    `json:"reason"`
	Expires   time.Time `json:"expires"`
}

type Finding struct {
	RuleID string `json:"rule_id,omitempty"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Sunset string `json:"sunset,omitempty"`
}

// Parse rejects unknown fields, ambiguous rule IDs and unbounded exceptions.
func Parse(data []byte) (*Policy, error) {
	if err := rejectDuplicateKeys(json.NewDecoder(bytes.NewReader(data)), 0); err != nil {
		return nil, fmt.Errorf("decode crypto policy: %w", err)
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("decode crypto policy: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("crypto policy contains trailing data")
	}
	if p.Rules == nil {
		return nil, fmt.Errorf("crypto policy requires a rules array")
	}
	ids := make(map[string]bool)
	for _, rule := range p.Rules {
		if strings.TrimSpace(rule.ID) == "" || ids[rule.ID] {
			return nil, fmt.Errorf("crypto policy has empty or duplicate rule ID %q", rule.ID)
		}
		ids[rule.ID] = true
		switch rule.AssetType {
		case "algorithm", "protocol", "certificate", "related-crypto-material":
		default:
			return nil, fmt.Errorf("rule %q has invalid asset type", rule.ID)
		}
		if rule.Action != "allow" && rule.Action != "deny" && rule.Action != "warning" && rule.Action != "deprecated" {
			return nil, fmt.Errorf("rule %q has invalid action", rule.ID)
		}
		if rule.Name == "" && rule.Primitive == "" && rule.ParameterSet == "" && rule.ParameterSetBelow == nil && rule.Curve == "" && rule.Mode == "" && rule.ProtocolType == "" && rule.Version == "" && rule.VersionBelow == "" && rule.MaterialType == "" && rule.MinSize == nil && rule.MaxSize == nil && rule.ExpiresWithinDays == nil && rule.SignatureAlgorithm == "" {
			return nil, fmt.Errorf("rule %q has no selector", rule.ID)
		}
		if (rule.Primitive != "" || rule.ParameterSet != "" || rule.ParameterSetBelow != nil || rule.Curve != "" || rule.Mode != "") && rule.AssetType != "algorithm" {
			return nil, fmt.Errorf("rule %q uses algorithm fields on another asset type", rule.ID)
		}
		if (rule.ProtocolType != "" || rule.Version != "" || rule.VersionBelow != "") && rule.AssetType != "protocol" {
			return nil, fmt.Errorf("rule %q uses protocol fields on another asset type", rule.ID)
		}
		if rule.VersionBelow != "" {
			if _, ok := numericVersion(rule.VersionBelow); !ok {
				return nil, fmt.Errorf("rule %q has invalid protocol version threshold", rule.ID)
			}
		}
		if (rule.MaterialType != "" || rule.MinSize != nil || rule.MaxSize != nil) && rule.AssetType != "related-crypto-material" {
			return nil, fmt.Errorf("rule %q uses material fields on another asset type", rule.ID)
		}
		if (rule.MinSize != nil && *rule.MinSize <= 0) || (rule.MaxSize != nil && *rule.MaxSize <= 0) ||
			(rule.MinSize != nil && rule.MaxSize != nil && *rule.MinSize > *rule.MaxSize) {
			return nil, fmt.Errorf("rule %q has invalid material size bounds", rule.ID)
		}
		if rule.ParameterSetBelow != nil && *rule.ParameterSetBelow == 0 {
			return nil, fmt.Errorf("rule %q has invalid parameter threshold", rule.ID)
		}
		if rule.ExpiresWithinDays != nil && (rule.AssetType != "certificate" || *rule.ExpiresWithinDays > 36500) {
			return nil, fmt.Errorf("rule %q has invalid certificate expiry threshold", rule.ID)
		}
		if rule.SignatureAlgorithm != "" && rule.AssetType != "certificate" {
			return nil, fmt.Errorf("rule %q uses a certificate field on another asset type", rule.ID)
		}
		if !rule.Sunset.IsZero() && rule.Action != "allow" && rule.Action != "deprecated" {
			return nil, fmt.Errorf("rule %q has a sunset but is not an allow or deprecated rule", rule.ID)
		}
	}
	for _, exception := range p.Exceptions {
		if !ids[exception.RuleID] || strings.TrimSpace(exception.Project) == "" || exception.Cluster == nil || exception.Namespace == nil || strings.TrimSpace(exception.Reason) == "" || exception.Expires.IsZero() {
			return nil, fmt.Errorf("invalid exception for rule %q: rule, project, cluster, namespace, reason and expiry are required", exception.RuleID)
		}
	}
	return &p, nil
}

func rejectDuplicateKeys(dec *json.Decoder, depth int) error {
	if depth > 128 {
		return fmt.Errorf("crypto policy nesting exceeds 128 levels")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok {
				return fmt.Errorf("invalid object key")
			}
			for i := 0; i < len(name); i++ {
				if name[i] >= 0x80 {
					return fmt.Errorf("non-ASCII object key %q", name)
				}
			}
			name = strings.ToLower(name)
			if seen[name] {
				return fmt.Errorf("duplicate field %q", name)
			}
			seen[name] = true
			if err := rejectDuplicateKeys(dec, depth+1); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	case json.Delim('['):
		for dec.More() {
			if err := rejectDuplicateKeys(dec, depth+1); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	default:
		return nil
	}
}

func numericVersion(value string) ([]uint64, bool) {
	parts := strings.Split(value, ".")
	if len(parts) == 0 || len(parts) > 8 {
		return nil, false
	}
	result := make([]uint64, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return nil, false
		}
		for _, ch := range part {
			if ch < '0' || ch > '9' {
				return nil, false
			}
		}
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return nil, false
		}
		result = append(result, n)
	}
	return result, true
}

func versionBelow(version, threshold string) bool {
	a, ok := numericVersion(version)
	if !ok {
		return false
	}
	b, ok := numericVersion(threshold)
	if !ok {
		return false
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y uint64
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func (r Rule) matches(asset cbom.Asset, now time.Time) (bool, bool, bool) {
	unknown := false
	curveConflict := false
	match := func(want, got string) bool {
		if want == "" {
			return true
		}
		if got == "" {
			unknown = true
			return true
		}
		return want == got
	}
	if !match(r.AssetType, asset.Properties.AssetType) || !match(r.Name, asset.Name) ||
		!match(r.SignatureAlgorithm, asset.SignatureAlgorithm) {
		return false, false, false
	}
	if r.Primitive != "" || r.ParameterSet != "" || r.ParameterSetBelow != nil || r.Curve != "" || r.Mode != "" {
		a := asset.Properties.Algorithm
		if a == nil {
			a = &cbom.AlgorithmProperties{}
		}
		curve := a.Curve
		if curve == "" {
			curve = a.EllipticCurve
		} else if a.EllipticCurve != "" && a.EllipticCurve != curve && r.Curve != "" {
			curveConflict = true
			curve = ""
		}
		// Qualified and unqualified names may denote the same curve, but
		// exact policy selectors cannot safely assume that equivalence.
		if r.Curve != "" && curve != "" && curve != r.Curve {
			selectorSuffix, curveSuffix := r.Curve, curve
			if i := strings.LastIndex(selectorSuffix, "/"); i >= 0 {
				selectorSuffix = selectorSuffix[i+1:]
			}
			if i := strings.LastIndex(curveSuffix, "/"); i >= 0 {
				curveSuffix = curveSuffix[i+1:]
			}
			if selectorSuffix != "" && selectorSuffix == curveSuffix {
				curve = ""
			}
		}
		if !match(r.Primitive, a.Primitive) || !match(r.ParameterSet, a.ParameterSetIdentifier) || !match(r.Curve, curve) || !match(r.Mode, a.Mode) {
			return false, false, false
		}
		if r.ParameterSetBelow != nil {
			size, err := strconv.ParseUint(a.ParameterSetIdentifier, 10, 64)
			if err != nil || size == 0 {
				unknown = true
			} else if size >= *r.ParameterSetBelow {
				return false, false, false
			}
		}
	}
	if r.ProtocolType != "" || r.Version != "" || r.VersionBelow != "" {
		p := asset.Properties.Protocol
		if p == nil {
			p = &cbom.ProtocolProperties{}
		}
		if !match(r.ProtocolType, p.Type) || !match(r.Version, p.Version) {
			return false, false, false
		}
		if r.VersionBelow != "" {
			if _, ok := numericVersion(p.Version); !ok {
				unknown = true
			} else if !versionBelow(p.Version, r.VersionBelow) {
				return false, false, false
			}
		}
	}
	if r.MaterialType != "" || r.MinSize != nil || r.MaxSize != nil {
		material := asset.Properties.RelatedMaterial
		if material == nil {
			material = &cbom.MaterialProperties{}
		}
		if !match(r.MaterialType, material.Type) {
			return false, false, false
		}
		if r.MinSize != nil || r.MaxSize != nil {
			if material.Size == nil || *material.Size <= 0 {
				unknown = true
			} else if (r.MinSize != nil && *material.Size < *r.MinSize) || (r.MaxSize != nil && *material.Size > *r.MaxSize) {
				return false, false, false
			}
		}
	}
	if r.ExpiresWithinDays != nil {
		cert := asset.Properties.Certificate
		if cert == nil {
			cert = &cbom.CertificateProperties{}
		}
		expiry, err := time.Parse(time.RFC3339, cert.NotValidAfter)
		if err != nil {
			unknown = true
		} else if expiry.After(now.Add(time.Duration(*r.ExpiresWithinDays) * 24 * time.Hour)) {
			return false, false, false
		}
	}
	return !unknown, unknown, curveConflict
}

// Evaluate never treats an unmatched asset as approved; dates are checked now,
// not at ingestion time.
func (p *Policy) Evaluate(asset cbom.Asset, project, cluster, namespace, sbomID string, now time.Time) []Finding {
	var findings []Finding
	if p != nil {
		for _, rule := range p.Rules {
			matched, unknown, curveConflict := rule.matches(asset, now)
			if unknown && (curveConflict || rule.Action != "allow" || (!rule.Sunset.IsZero() && !now.Before(rule.Sunset))) {
				reason := "missing or invalid rule selector metadata"
				if curveConflict {
					reason = "conflicting curve declarations"
				}
				findings = append(findings, Finding{RuleID: rule.ID, Status: "unknown", Reason: reason})
			}
			if !matched {
				continue
			}
			status := "allowed"
			switch rule.Action {
			case "warning", "deprecated":
				status = rule.Action
			case "deny":
				status = "violation"
			}
			if !rule.Sunset.IsZero() && !now.Before(rule.Sunset) {
				status = "violation"
			}
			f := Finding{RuleID: rule.ID, Status: status}
			if !rule.Sunset.IsZero() {
				f.Sunset = rule.Sunset.Format(time.RFC3339Nano)
			}
			if status == "violation" || status == "warning" || status == "deprecated" {
				for _, exception := range p.Exceptions {
					if exception.RuleID == rule.ID && exception.Project == project && exception.Cluster != nil && *exception.Cluster == cluster && exception.Namespace != nil && *exception.Namespace == namespace && (exception.SBOMID == "" || exception.SBOMID == sbomID) && now.Before(exception.Expires) {
						f.Status, f.Reason = "exception", exception.Reason
						break
					}
				}
			}
			findings = append(findings, f)
		}
	}
	if asset.Properties.AssetType == "certificate" {
		var expiryText string
		if cert := asset.Properties.Certificate; cert != nil {
			expiryText = cert.NotValidAfter
		}
		expiry, err := time.Parse(time.RFC3339, expiryText)
		switch {
		case err != nil:
			findings = append(findings, Finding{Status: "unknown", Reason: "missing or invalid certificate expiry"})
		case !now.Before(expiry):
			findings = append(findings, Finding{Status: "violation", Reason: "certificate expired"})
		}
	}
	if len(findings) == 0 {
		findings = append(findings, Finding{Status: "unknown", Reason: "no matching policy rule"})
	}
	return findings
}

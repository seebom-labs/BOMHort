package cbom

import json "github.com/goccy/go-json"

// CertificateEvidence contains unverified source-reported identifiers.
type CertificateEvidence struct {
	SerialNumber      string `json:"serial_number,omitempty"`
	SHA256Fingerprint string `json:"sha256_fingerprint,omitempty"`
}

func hexString(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func validSerial(s string) bool {
	return len(s) > 0 && len(s) <= 40 && hexString(s)
}

func validFingerprint(s string) bool {
	if len(s) == 64 {
		return hexString(s)
	}
	if len(s) != 95 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i%3 == 2 {
			if s[i] != ':' {
				return false
			}
		} else if !hexString(s[i : i+1]) {
			return false
		}
	}
	return true
}

// UnmarshalJSON also validates existing stored snapshots before exposing them.
func (e *CertificateEvidence) UnmarshalJSON(raw []byte) error {
	var fields struct {
		SerialNumber      json.RawMessage `json:"serial_number"`
		SHA256Fingerprint json.RawMessage `json:"sha256_fingerprint"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	*e = CertificateEvidence{}
	var value string
	if json.Unmarshal(fields.SerialNumber, &value) == nil && validSerial(value) {
		e.SerialNumber = value
	}
	if json.Unmarshal(fields.SHA256Fingerprint, &value) == nil && validFingerprint(value) {
		e.SHA256Fingerprint = value
	}
	return nil
}

func extractCertificateEvidence(raw json.RawMessage) *CertificateEvidence {
	var properties []struct {
		Name  string          `json:"name"`
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(raw, &properties) != nil {
		return nil
	}
	var result CertificateEvidence
	counts := map[string]int{}
	for _, property := range properties {
		if property.Name != "x509:serial-number" && property.Name != "x509:sha256-fingerprint" {
			continue
		}
		counts[property.Name]++
		var value string
		if json.Unmarshal(property.Value, &value) != nil {
			continue
		}
		switch property.Name {
		case "x509:serial-number":
			if validSerial(value) {
				result.SerialNumber = value
			}
		case "x509:sha256-fingerprint":
			if validFingerprint(value) {
				result.SHA256Fingerprint = value
			}
		}
	}
	if counts["x509:serial-number"] != 1 {
		result.SerialNumber = ""
	}
	if counts["x509:sha256-fingerprint"] != 1 {
		result.SHA256Fingerprint = ""
	}
	if result == (CertificateEvidence{}) {
		return nil
	}
	return &result
}

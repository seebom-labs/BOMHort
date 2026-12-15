package cbom

import (
	"bytes"
	stdjson "encoding/json"

	json "github.com/goccy/go-json"
)

// CertificateEvidence contains unverified source-reported identifiers.
type CertificateEvidence struct {
	SerialNumber       string                  `json:"serial_number,omitempty"`
	SHA256Fingerprint  string                  `json:"sha256_fingerprint,omitempty"`
	SchemaSerialNumber string                  `json:"schema_serial_number,omitempty"`
	SchemaFingerprint  *CertificateFingerprint `json:"schema_fingerprint,omitempty"`
}

type CertificateFingerprint struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}

// uniqueField rejects repeated keys, including duplicates with invalid values.
func uniqueField(raw []byte, name string) stdjson.RawMessage {
	decoder := stdjson.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != stdjson.Delim('{') {
		return nil
	}
	var result stdjson.RawMessage
	count := 0
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil
		}
		var value stdjson.RawMessage
		if decoder.Decode(&value) != nil {
			return nil
		}
		if key == name {
			count++
			result = value
		}
	}
	if count != 1 {
		return nil
	}
	return result
}

func schemaFingerprint(raw []byte) *CertificateFingerprint {
	var alg, content string
	if stdjson.Unmarshal(uniqueField(raw, "alg"), &alg) != nil ||
		stdjson.Unmarshal(uniqueField(raw, "content"), &content) != nil {
		return nil
	}
	lengths := map[string]int{
		"MD5": 32, "SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128,
		"SHA3-256": 64, "SHA3-384": 96, "SHA3-512": 128,
		"BLAKE2b-256": 64, "BLAKE2b-384": 96, "BLAKE2b-512": 128,
		"BLAKE3": 64, "Streebog-256": 64, "Streebog-512": 128,
	}
	if lengths[alg] == 0 || len(content) != lengths[alg] || !hexString(content) {
		return nil
	}
	return &CertificateFingerprint{Algorithm: alg, Content: content}
}

func (c *CertificateProperties) UnmarshalJSON(raw []byte) error {
	type fields CertificateProperties
	var decoded struct {
		*fields
		NotValidBefore json.RawMessage `json:"notValidBefore"`
		NotValidAfter  json.RawMessage `json:"notValidAfter"`
	}
	decoded.fields = (*fields)(c)
	*c = CertificateProperties{}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	c.NotValidBefore = rawScalarText(decoded.NotValidBefore)
	c.NotValidAfter = rawScalarText(decoded.NotValidAfter)
	var serial string
	if stdjson.Unmarshal(uniqueField(raw, "serialNumber"), &serial) == nil && validSerial(serial) {
		c.schemaSerial = serial
	}
	c.schemaFingerprint = schemaFingerprint(uniqueField(raw, "fingerprint"))
	return nil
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
	var serial, fp, schemaSerial string
	if json.Unmarshal(fields.SerialNumber, &serial) == nil && validSerial(serial) {
		e.SerialNumber = serial
	}
	if json.Unmarshal(fields.SHA256Fingerprint, &fp) == nil && validFingerprint(fp) {
		e.SHA256Fingerprint = fp
	}
	if stdjson.Unmarshal(uniqueField(raw, "schema_serial_number"), &schemaSerial) == nil && validSerial(schemaSerial) {
		e.SchemaSerialNumber = schemaSerial
	}
	e.SchemaFingerprint = schemaFingerprint(uniqueField(raw, "schema_fingerprint"))
	return nil
}

func extractCertificateEvidence(raw json.RawMessage, certificate *CertificateProperties) *CertificateEvidence {
	var properties []struct {
		Name  string          `json:"name"`
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(raw, &properties) != nil {
		properties = nil
	}
	var result CertificateEvidence
	if certificate != nil {
		result.SchemaSerialNumber = certificate.schemaSerial
		result.SchemaFingerprint = certificate.schemaFingerprint
	}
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

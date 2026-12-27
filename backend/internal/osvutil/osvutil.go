// Package osvutil provides shared utility functions for processing OSV vulnerability data.
package osvutil

import (
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

// ClassifySeverity maps OSV severity data to a simple category (CRITICAL/HIGH/MEDIUM/LOW).
// It tries multiple strategies in order:
//  0. Malicious package IDs (MAL-* from OpenSSF) are always CRITICAL
//  1. CVSS score via ExtractCVSS (v4 > v3.1 > v3.0, numeric or vector string)
//  2. database_specific.severity (GHSA entries often have this)
//  3. Fallback: MEDIUM if any severity data exists, LOW otherwise
func ClassifySeverity(v osv.VulnEntry) string {
	if strings.HasPrefix(v.ID, "MAL-") {
		return "CRITICAL"
	}
	if score, _, _, ok := extractCVSS(v); ok {
		return scoreToSeverity(score)
	}

	// Check database_specific.severity (common in GHSA entries).
	if v.DatabaseSpecific != nil {
		if sev, ok := v.DatabaseSpecific["severity"]; ok {
			if sevStr, ok := sev.(string); ok {
				upper := strings.ToUpper(sevStr)
				switch upper {
				case "CRITICAL", "HIGH", "MEDIUM", "LOW":
					return upper
				}
			}
		}
	}

	if len(v.Severity) > 0 {
		return "MEDIUM"
	}
	return "LOW"
}

// ExtractCVSS returns the highest-version CVSS base score, vector string, and
// version ("4.0", "3.1", "3.0") from an OSV entry, preferring v4 > v3.1 > v3.0.
// Returns (0, "", "") when no valid CVSS v3/v4 entry is present.
func ExtractCVSS(v osv.VulnEntry) (score float64, vector string, version string) {
	score, vector, version, ok := extractCVSS(v)
	if !ok {
		return 0, "", ""
	}
	return score, vector, version
}

func extractCVSS(v osv.VulnEntry) (score float64, vector string, version string, found bool) {
	bestRank := 0
	for _, s := range v.Severity {
		raw := strings.TrimSpace(s.Score)
		if raw == "" {
			continue
		}
		var (
			rank int
			ver  string
			vec  string
			sc   float64 = -1
		)
		switch {
		case strings.HasPrefix(raw, "CVSS:4.0/"):
			trimmed := strings.TrimSuffix(raw, "/")
			sc = computeCVSSv4BaseScore(trimmed)
			if sc >= 0 {
				rank, ver, vec = 4, "4.0", trimmed
			}
		case s.Type == "CVSS_V4":
			if f, ok := parseNumericCVSS(raw); ok {
				rank, ver, sc = 4, "4.0", f
			}
		case strings.HasPrefix(raw, "CVSS:3.1/"):
			trimmed := strings.TrimSuffix(raw, "/")
			sc = computeCVSSv3BaseScore(trimmed)
			if sc >= 0 {
				rank, ver, vec = 3, "3.1", trimmed
			}
		case strings.HasPrefix(raw, "CVSS:3.0/"):
			trimmed := strings.TrimSuffix(raw, "/")
			sc = computeCVSSv3BaseScore(trimmed)
			if sc >= 0 {
				rank, ver, vec = 2, "3.0", trimmed
			}
		case s.Type == "CVSS_V3":
			if f, ok := parseNumericCVSS(raw); ok {
				rank, sc = 1, f
			}
		}
		if rank > bestRank {
			bestRank = rank
			score, vector, version, found = sc, vec, ver, true
		}
	}
	return score, vector, version, found
}

func parseNumericCVSS(raw string) (float64, bool) {
	if strings.Contains(raw, "/") {
		return 0, false
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 10 {
		return 0, false
	}
	return math.Round(f*10) / 10, true
}

// scoreToSeverity maps a CVSS numeric base score to a severity label.
func scoreToSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// ParseCVSSScore extracts a numeric base score from a CVSS v3/v4 vector string
// or a plain numeric string. Returns -1 if the input cannot be parsed.
func ParseCVSSScore(score string) float64 {
	s := strings.TrimSpace(score)
	if s == "" {
		return -1
	}
	if f, ok := parseNumericCVSS(s); ok {
		return f
	}
	if strings.HasPrefix(s, "CVSS:4.0/") {
		return computeCVSSv4BaseScore(s)
	}
	if strings.HasPrefix(s, "CVSS:3") {
		if computed := computeCVSSv3BaseScore(s); computed >= 0 {
			return computed
		}
	}
	return -1
}

// computeCVSSv3BaseScore calculates the CVSS v3.x base score from a vector string.
// Returns -1 if the vector is malformed.
func computeCVSSv3BaseScore(vector string) float64 {
	parts := strings.Split(vector, "/")
	metrics := make(map[string]string, 8)
	for _, p := range parts[1:] { // Skip "CVSS:3.x"
		kv := strings.SplitN(p, ":", 2)
		if len(kv) == 2 {
			metrics[kv[0]] = kv[1]
		}
	}

	av, ok := attackVectorScore[metrics["AV"]]
	if !ok {
		return -1
	}
	ac, ok := attackComplexityScore[metrics["AC"]]
	if !ok {
		return -1
	}
	ui, ok := userInteractionScore[metrics["UI"]]
	if !ok {
		return -1
	}
	scope := metrics["S"]
	if scope != "U" && scope != "C" {
		return -1
	}
	pr, ok := privilegesRequiredScore(metrics["PR"], scope)
	if !ok {
		return -1
	}
	c, ok := impactScore[metrics["C"]]
	if !ok {
		return -1
	}
	i, ok := impactScore[metrics["I"]]
	if !ok {
		return -1
	}
	a, ok := impactScore[metrics["A"]]
	if !ok {
		return -1
	}

	// Impact Sub Score
	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))

	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}

	if impact <= 0 {
		return 0.0
	}

	exploitability := 8.22 * av * ac * pr * ui

	var base float64
	if scope == "U" {
		base = impact + exploitability
		if base > 10.0 {
			base = 10.0
		}
	} else {
		base = 1.08 * (impact + exploitability)
		if base > 10.0 {
			base = 10.0
		}
	}

	// CVSS "Roundup": round up to 1 decimal place.
	return roundUp(base)
}

// roundUp rounds a float64 up to 1 decimal place (CVSS standard rounding).
func roundUp(v float64) float64 {
	x := math.Round(v*100000) / 100000 // eliminate floating point noise
	return math.Ceil(x*10) / 10
}

var attackVectorScore = map[string]float64{
	"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20,
}

var attackComplexityScore = map[string]float64{
	"L": 0.77, "H": 0.44,
}

var userInteractionScore = map[string]float64{
	"N": 0.85, "R": 0.62,
}

func privilegesRequiredScore(value, scope string) (float64, bool) {
	if scope == "C" {
		switch value {
		case "N":
			return 0.85, true
		case "L":
			return 0.68, true
		case "H":
			return 0.50, true
		}
	} else {
		switch value {
		case "N":
			return 0.85, true
		case "L":
			return 0.62, true
		case "H":
			return 0.27, true
		}
	}
	return 0, false
}

var impactScore = map[string]float64{
	"H": 0.56, "L": 0.22, "N": 0.00,
}

// ExtractCWEs reads the weakness classes from an OSV entry's
// database_specific.cwe_ids — what GitHub Advisory Database fills in and what
// NVD-sourced entries often lack (#409). Entries in the wild arrive as an
// array or a single string; anything else is ignored. Values are normalised
// to CWE-<number> (case, missing prefix), deduplicated and sorted so the
// stored order is stable for the register views. nil means "no CWEs known",
// matching the column default.
func ExtractCWEs(v osv.VulnEntry) []string {
	if v.DatabaseSpecific == nil {
		return nil
	}
	raw, ok := v.DatabaseSpecific["cwe_ids"]
	if !ok {
		return nil
	}

	var items []interface{}
	switch typed := raw.(type) {
	case []interface{}:
		items = typed
	case string:
		items = []interface{}{typed}
	default:
		return nil
	}

	seen := make(map[string]bool, len(items))
	var out []string
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			continue
		}
		s = strings.TrimSpace(s)
		s = strings.ToUpper(s)
		if !strings.HasPrefix(s, "CWE-") {
			s = "CWE-" + s
		}
		number := strings.TrimPrefix(s, "CWE-")
		if number == "" {
			continue
		}
		for _, r := range number {
			if r < '0' || r > '9' {
				number = ""
				break
			}
		}
		if number == "" {
			continue
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// ExtractFixedVersion finds the first "fixed" version from OSV affected data.
func ExtractFixedVersion(v osv.VulnEntry) string {
	for _, a := range v.Affected {
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					return e.Fixed
				}
			}
		}
	}
	return ""
}

// ExtractAffectedVersions collects all explicitly listed affected versions.
func ExtractAffectedVersions(v osv.VulnEntry) []string {
	var versions []string
	for _, a := range v.Affected {
		versions = append(versions, a.Versions...)
	}
	if versions == nil {
		versions = []string{}
	}
	return versions
}

// Package cvelist syncs and parses CVE JSON 5.x records from CVEProject/cvelistV5.
package cvelist

import (
	"io"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-json"
)

// Record holds the projected fields of one CVE JSON 5.x document.
type Record struct {
	CVEID               string
	CNACVSS             float32
	CNACVSSVector       string
	CNACVSSVersion      string
	ADPCVSS             float32
	ADPCVSSVector       string
	ADPCVSSVersion      string
	SSVCExploitation    string
	SSVCAutomatable     string
	SSVCTechnicalImpact string
	SSVCTimestamp       time.Time
	CWEIDs              []string
	AffectedPURLs       []string
	Modified            time.Time
}

type rawCVERecord struct {
	CVEMetadata struct {
		CVEID         string `json:"cveId"`
		State         string `json:"state"`
		DateUpdated   string `json:"dateUpdated"`
		DatePublished string `json:"datePublished"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA rawContainer   `json:"cna"`
		ADP []rawContainer `json:"adp"`
	} `json:"containers"`
}

type rawContainer struct {
	ProviderMetadata struct {
		ShortName   string `json:"shortName"`
		DateUpdated string `json:"dateUpdated"`
	} `json:"providerMetadata"`
	Affected     []rawAffected    `json:"affected"`
	ProblemTypes []rawProblemType `json:"problemTypes"`
	Metrics      []rawMetric      `json:"metrics"`
}

type rawAffected struct {
	PackageURL string `json:"packageURL"`
}

type rawProblemType struct {
	Descriptions []struct {
		CWEID       string `json:"cweId"`
		Description string `json:"description"`
	} `json:"descriptions"`
}

type rawMetric struct {
	CVSSV4_0 *rawCVSS `json:"cvssV4_0"`
	CVSSV3_1 *rawCVSS `json:"cvssV3_1"`
	CVSSV3_0 *rawCVSS `json:"cvssV3_0"`
	Other    *struct {
		Type    string `json:"type"`
		Content struct {
			Timestamp string              `json:"timestamp"`
			Options   []map[string]string `json:"options"`
		} `json:"content"`
	} `json:"other"`
}

type rawCVSS struct {
	Version      string  `json:"version"`
	BaseScore    float64 `json:"baseScore"`
	VectorString string  `json:"vectorString"`
}

// ParseRecord decodes a CVE JSON 5.x document. Rejected or non-CVE records
// return ok=false with a nil error.
func ParseRecord(r io.Reader) (Record, bool, error) {
	var raw rawCVERecord
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return Record{}, false, err
	}

	cveID := strings.ToUpper(strings.TrimSpace(raw.CVEMetadata.CVEID))
	if !strings.HasPrefix(cveID, "CVE-") {
		return Record{}, false, nil
	}
	if strings.EqualFold(raw.CVEMetadata.State, "REJECTED") {
		return Record{}, false, nil
	}

	rec := Record{
		CVEID:    cveID,
		Modified: parseTimestamp(raw.CVEMetadata.DateUpdated, raw.CVEMetadata.DatePublished),
	}
	if rec.Modified.IsZero() {
		rec.Modified = time.Now().UTC()
	}

	rec.CNACVSS, rec.CNACVSSVector, rec.CNACVSSVersion = extractBestCVSS(raw.Containers.CNA.Metrics)

	cweSet := make(map[string]struct{})
	purlSet := make(map[string]struct{})
	collectContainerExtras(raw.Containers.CNA, cweSet, purlSet)

	// Prefer CISA-ADP when multiple ADP containers provide CVSS or SSVC.
	var adpCVSSSet bool
	for _, adp := range raw.Containers.ADP {
		collectContainerExtras(adp, cweSet, purlSet)

		isCISA := strings.EqualFold(adp.ProviderMetadata.ShortName, "CISA-ADP")
		score, vector, version := extractBestCVSS(adp.Metrics)
		if score > 0 && (!adpCVSSSet || isCISA) {
			rec.ADPCVSS, rec.ADPCVSSVector, rec.ADPCVSSVersion = score, vector, version
			adpCVSSSet = true
		}

		if rec.SSVCExploitation == "" || isCISA {
			if exp, auto, tech, ts, ok := extractSSVC(adp); ok {
				rec.SSVCExploitation = exp
				rec.SSVCAutomatable = auto
				rec.SSVCTechnicalImpact = tech
				rec.SSVCTimestamp = ts
			}
		}
	}

	rec.CWEIDs = sortedKeys(cweSet)
	rec.AffectedPURLs = sortedKeys(purlSet)
	return rec, true, nil
}

func collectContainerExtras(c rawContainer, cweSet, purlSet map[string]struct{}) {
	for _, pt := range c.ProblemTypes {
		for _, d := range pt.Descriptions {
			if cwe := normalizeCWE(d.CWEID); cwe != "" {
				cweSet[cwe] = struct{}{}
			}
		}
	}
	for _, a := range c.Affected {
		if p := strings.TrimSpace(a.PackageURL); p != "" {
			purlSet[p] = struct{}{}
		}
	}
}

func extractBestCVSS(metrics []rawMetric) (float32, string, string) {
	var bestScore float32
	var bestVector, bestVersion string
	bestRank := 0

	consider := func(c *rawCVSS, rank int, defaultVer string) {
		if c == nil || c.BaseScore <= 0 || rank < bestRank {
			return
		}
		ver := strings.TrimSpace(c.Version)
		if ver == "" {
			ver = defaultVer
		}
		bestScore = float32(c.BaseScore)
		bestVector = strings.TrimSpace(c.VectorString)
		bestVersion = ver
		bestRank = rank
	}

	for _, m := range metrics {
		consider(m.CVSSV3_0, 1, "3.0")
		consider(m.CVSSV3_1, 2, "3.1")
		consider(m.CVSSV4_0, 3, "4.0")
	}
	return bestScore, bestVector, bestVersion
}

func extractSSVC(adp rawContainer) (exploitation, automatable, techImpact string, ts time.Time, ok bool) {
	for _, m := range adp.Metrics {
		if m.Other == nil || !strings.EqualFold(m.Other.Type, "ssvc") {
			continue
		}
		for _, opt := range m.Other.Content.Options {
			for k, v := range opt {
				val := strings.ToLower(strings.TrimSpace(v))
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "exploitation":
					exploitation = val
				case "automatable":
					automatable = val
				case "technical impact":
					techImpact = val
				}
			}
		}
		if exploitation == "" && automatable == "" && techImpact == "" {
			continue
		}
		ts = parseTimestamp(m.Other.Content.Timestamp, adp.ProviderMetadata.DateUpdated)
		return exploitation, automatable, techImpact, ts, true
	}
	return "", "", "", time.Time{}, false
}

func normalizeCWE(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "CWE-") {
		s = "CWE-" + s
	}
	num := strings.TrimPrefix(s, "CWE-")
	if num == "" {
		return ""
	}
	for _, r := range num {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return s
}

func parseTimestamp(candidates ...string) time.Time {
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, c); err == nil {
			return t.UTC()
		}
		if t, err := time.Parse(time.RFC3339, c); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

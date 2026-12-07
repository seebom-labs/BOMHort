package cvelist

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	json "github.com/goccy/go-json"
)

const cisaADPOrgID = "134c704f-9b21-4f2e-91b3-4a467353bcc0"

var cwePattern = regexp.MustCompile(`(?i)\bCWE-(\d+)\b`)

// Record is BOMHort's projection of a CVE JSON 5.x document from cvelistV5.
type Record struct {
	CVEID               string
	State               string
	CNACVSSScore        float64
	CNACVSSVector       string
	CNACVSSVersion      string
	ADPCVSSScore        float64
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

// NormalizeCVE validates and normalizes a CVE identifier (e.g. CVE-2024-45338).
func NormalizeCVE(id string) (string, bool) {
	s := strings.ToUpper(strings.TrimSpace(id))
	parts := strings.Split(s, "-")
	if len(parts) != 3 || parts[0] != "CVE" {
		return "", false
	}
	if len(parts[1]) != 4 || !isDigits(parts[1]) {
		return "", false
	}
	if len(parts[2]) < 4 || !isDigits(parts[2]) {
		return "", false
	}
	return s, true
}

// CVEPath returns the relative repository path for id within cvelistV5
// (e.g. "cves/2024/45xxx/CVE-2024-45338.json").
func CVEPath(id string) (string, bool) {
	cve, ok := NormalizeCVE(id)
	if !ok {
		return "", false
	}
	parts := strings.Split(cve, "-")
	year, seq := parts[1], parts[2]
	bucket := seq[:len(seq)-3] + "xxx"
	return fmt.Sprintf("cves/%s/%s/%s.json", year, bucket, cve), true
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

type rawCVERecord struct {
	DataType   string      `json:"dataType"`
	Metadata   rawMetadata `json:"cveMetadata"`
	Containers struct {
		CNA *rawContainer  `json:"cna"`
		ADP []rawContainer `json:"adp"`
	} `json:"containers"`
}

type rawMetadata struct {
	CVEID         string `json:"cveId"`
	State         string `json:"state"`
	DateUpdated   string `json:"dateUpdated"`
	DatePublished string `json:"datePublished"`
	DateReserved  string `json:"dateReserved"`
}

type rawContainer struct {
	ProviderMetadata struct {
		OrgID       string `json:"orgId"`
		ShortName   string `json:"shortName"`
		DateUpdated string `json:"dateUpdated"`
	} `json:"providerMetadata"`
	Affected []struct {
		PackageURL string `json:"packageURL"`
	} `json:"affected"`
	ProblemTypes []struct {
		Descriptions []struct {
			Type        string `json:"type"`
			CWEID       string `json:"cweId"`
			Description string `json:"description"`
		} `json:"descriptions"`
	} `json:"problemTypes"`
	Metrics []rawMetric `json:"metrics"`
}

type rawMetric struct {
	CVSSV4_0 *rawCVSS  `json:"cvssV4_0"`
	CVSSV3_1 *rawCVSS  `json:"cvssV3_1"`
	CVSSV3_0 *rawCVSS  `json:"cvssV3_0"`
	CVSSV2_0 *rawCVSS  `json:"cvssV2_0"`
	Other    *rawOther `json:"other"`
}

type rawCVSS struct {
	Version      string  `json:"version"`
	BaseScore    float64 `json:"baseScore"`
	VectorString string  `json:"vectorString"`
}

type rawOther struct {
	Type    string          `json:"type"`
	Content json.RawMessage `json:"content"`
}

type rawSSVCContent struct {
	Timestamp string              `json:"timestamp"`
	Options   []map[string]string `json:"options"`
}

type cvssCandidate struct {
	score   float64
	vector  string
	version string
	rank    int
	isCISA  bool
}

// ParseRecord decodes one CVE JSON 5.x record into BOMHort's flattened Record.
func ParseRecord(data []byte) (Record, error) {
	var raw rawCVERecord
	if err := json.Unmarshal(data, &raw); err != nil {
		return Record{}, fmt.Errorf("parse CVE JSON: %w", err)
	}
	cveID, ok := NormalizeCVE(raw.Metadata.CVEID)
	if !ok {
		return Record{}, fmt.Errorf("invalid cveMetadata.cveId %q", raw.Metadata.CVEID)
	}

	rec := Record{
		CVEID:    cveID,
		State:    strings.ToUpper(strings.TrimSpace(raw.Metadata.State)),
		Modified: firstParsedTime(raw.Metadata.DateUpdated, raw.Metadata.DatePublished, raw.Metadata.DateReserved),
	}

	cweSet := make(map[string]struct{})
	purlSet := make(map[string]struct{})

	if raw.Containers.CNA != nil {
		cna := raw.Containers.CNA
		bestCNA := pickBestCVSS(cna.Metrics, false)
		rec.CNACVSSScore = bestCNA.score
		rec.CNACVSSVector = bestCNA.vector
		rec.CNACVSSVersion = bestCNA.version
		collectContainerDetails(cna, cweSet, purlSet)
	}

	var bestADP cvssCandidate
	for i := range raw.Containers.ADP {
		adp := &raw.Containers.ADP[i]
		isCISA := isCISAADP(adp)
		if cand := pickBestCVSS(adp.Metrics, isCISA); betterCVSS(cand, bestADP) {
			bestADP = cand
		}
		collectContainerDetails(adp, cweSet, purlSet)
		extractSSVC(adp, &rec)
	}
	rec.ADPCVSSScore = bestADP.score
	rec.ADPCVSSVector = bestADP.vector
	rec.ADPCVSSVersion = bestADP.version

	rec.CWEIDs = sortedKeys(cweSet)
	rec.AffectedPURLs = sortedKeys(purlSet)
	return rec, nil
}

func isCISAADP(c *rawContainer) bool {
	return c.ProviderMetadata.OrgID == cisaADPOrgID ||
		strings.EqualFold(c.ProviderMetadata.ShortName, "CISA-ADP")
}

func collectContainerDetails(c *rawContainer, cwes, purls map[string]struct{}) {
	for _, a := range c.Affected {
		p := strings.TrimSpace(a.PackageURL)
		if p != "" {
			purls[p] = struct{}{}
		}
	}
	for _, pt := range c.ProblemTypes {
		for _, d := range pt.Descriptions {
			if id, ok := normalizeCWE(d.CWEID); ok {
				cwes[id] = struct{}{}
			}
			// Many CNA problemTypes omit cweId and put "CWE-405: ..." in description.
			if strings.EqualFold(d.Type, "CWE") || d.CWEID == "" {
				for _, m := range cwePattern.FindAllStringSubmatch(d.Description, -1) {
					if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
						cwes[fmt.Sprintf("CWE-%d", n)] = struct{}{}
					}
				}
			}
		}
	}
}

func normalizeCWE(raw string) (string, bool) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return "", false
	}
	if !strings.HasPrefix(s, "CWE-") {
		s = "CWE-" + s
	}
	num := strings.TrimPrefix(s, "CWE-")
	if !isDigits(num) {
		return "", false
	}
	return s, true
}

func extractSSVC(adp *rawContainer, rec *Record) {
	for _, m := range adp.Metrics {
		if m.Other == nil || !strings.EqualFold(strings.TrimSpace(m.Other.Type), "ssvc") || len(m.Other.Content) == 0 {
			continue
		}
		var content rawSSVCContent
		if err := json.Unmarshal(m.Other.Content, &content); err != nil {
			continue
		}
		var exp, auto, ti string
		for _, opt := range content.Options {
			for k, v := range opt {
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "exploitation":
					exp = normalizeExploitation(v)
				case "automatable":
					auto = normalizeYesNo(v)
				case "technical impact":
					ti = normalizeTechnicalImpact(v)
				}
			}
		}
		if exp == "" && auto == "" && ti == "" {
			continue
		}
		ts := firstParsedTime(content.Timestamp, adp.ProviderMetadata.DateUpdated)
		if rec.SSVCExploitation != "" && !ts.After(rec.SSVCTimestamp) && !isCISAADP(adp) {
			continue
		}
		rec.SSVCExploitation = exp
		rec.SSVCAutomatable = auto
		rec.SSVCTechnicalImpact = ti
		rec.SSVCTimestamp = ts
	}
}

func pickBestCVSS(metrics []rawMetric, isCISA bool) cvssCandidate {
	var best cvssCandidate
	for _, m := range metrics {
		for _, entry := range []struct {
			obj     *rawCVSS
			version string
			rank    int
		}{
			{m.CVSSV4_0, "4.0", 4},
			{m.CVSSV3_1, "3.1", 3},
			{m.CVSSV3_0, "3.0", 2},
			{m.CVSSV2_0, "2.0", 1},
		} {
			if entry.obj == nil {
				continue
			}
			vec := strings.TrimSpace(entry.obj.VectorString)
			if vec == "" && entry.obj.BaseScore == 0 {
				continue
			}
			ver := strings.TrimSpace(entry.obj.Version)
			if ver == "" {
				ver = entry.version
			}
			cand := cvssCandidate{
				score:   entry.obj.BaseScore,
				vector:  vec,
				version: ver,
				rank:    entry.rank,
				isCISA:  isCISA,
			}
			if betterCVSS(cand, best) {
				best = cand
			}
		}
	}
	return best
}

func betterCVSS(a, b cvssCandidate) bool {
	if a.rank == 0 {
		return false
	}
	if b.rank == 0 {
		return true
	}
	if a.isCISA != b.isCISA {
		return a.isCISA
	}
	if a.rank != b.rank {
		return a.rank > b.rank
	}
	if (a.vector != "") != (b.vector != "") {
		return a.vector != ""
	}
	return a.score > b.score
}

func parseTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func firstParsedTime(values ...string) time.Time {
	for _, v := range values {
		if t, ok := parseTime(v); ok {
			return t
		}
	}
	return time.Time{}
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"mime"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	json "github.com/goccy/go-json"
	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

var version = "dev"

const (
	sarifSchemaVersion = "2.1.0"
	sarifSchemaURI     = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
	sarifToolName      = "BOMHort"
	sarifInfoURI       = "https://github.com/seebom-labs/BOMHort"
	sarifContentType   = "application/sarif+json"
	maxSARIFResults    = 25000
	maxSARIFTextRunes  = 1024
)

var sarifFingerprintNamespace = uuid.MustParse("7c6b9a2e-3b1e-4d5a-9b8f-2f4c1a8d7e90")

// SARIFLog represents the top-level SARIF 2.1.0 document.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun represents a single analysis run.
type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

// SARIFTool describes the analysis tool.
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver describes the tool driver component.
type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []SARIFRule `json:"rules"`
}

// SARIFReportingConfiguration defines default rule severity configuration.
type SARIFReportingConfiguration struct {
	Level string `json:"level,omitempty"`
}

// SARIFRule describes a vulnerability rule.
type SARIFRule struct {
	ID                   string                         `json:"id"`
	Name                 string                         `json:"name,omitempty"`
	ShortDescription     *SARIFMultiformatMessageString `json:"shortDescription,omitempty"`
	FullDescription      *SARIFMultiformatMessageString `json:"fullDescription,omitempty"`
	Help                 *SARIFMultiformatMessageString `json:"help,omitempty"`
	HelpURI              string                         `json:"helpUri,omitempty"`
	DefaultConfiguration *SARIFReportingConfiguration   `json:"defaultConfiguration,omitempty"`
	Properties           map[string]interface{}         `json:"properties,omitempty"`
}

// SARIFMultiformatMessageString encapsulates formatted or plain text messages.
type SARIFMultiformatMessageString struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

// SARIFResult represents a single finding.
type SARIFResult struct {
	RuleID              string                        `json:"ruleId"`
	Level               string                        `json:"level,omitempty"`
	Message             SARIFMultiformatMessageString `json:"message"`
	Locations           []SARIFLocation               `json:"locations,omitempty"`
	CorrelationGUID     string                        `json:"correlationGuid,omitempty"`
	PartialFingerprints map[string]string             `json:"partialFingerprints,omitempty"`
	Properties          map[string]interface{}        `json:"properties,omitempty"`
	Suppressions        []SARIFSuppression            `json:"suppressions,omitempty"`
}

// SARIFLocation describes the physical location of a finding.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

// SARIFPhysicalLocation describes the file or artifact.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
}

// SARIFArtifactLocation specifies the URI of the artifact.
type SARIFArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// SARIFSuppression records a suppression (e.g. from VEX).
type SARIFSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

func sarifLevel(severity string) string {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	case "LOW":
		return "note"
	default:
		return "none"
	}
}

func sarifLevelRank(level string) int {
	switch level {
	case "error":
		return 3
	case "warning":
		return 2
	case "note":
		return 1
	default:
		return 0
	}
}

func formatSARIFCVSS(score float32) string {
	if score <= 0 {
		return ""
	}
	if score > 10 {
		score = 10
	}
	formatted := strconv.FormatFloat(float64(score), 'f', 1, 32)
	if formatted == "0.0" {
		return "0.1"
	}
	return formatted
}

func truncateSARIFText(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	b.Grow(maxRunes)
	count := 0
	for _, r := range s {
		if count >= maxRunes-3 {
			break
		}
		b.WriteRune(r)
		count++
	}
	b.WriteString("...")
	return b.String()
}

func hasPublicAdvisoryURI(ruleID, advisorySource string) bool {
	if advisorySource == "private" || ruleID == "" || ruleID == "UNKNOWN" {
		return false
	}
	for _, prefix := range []string{
		"CVE-", "GHSA-", "GO-", "PYSEC-", "RUSTSEC-", "OSV-",
		"ALSA-", "RHSA-", "DSA-", "DLA-", "ELA-", "USN-",
	} {
		if strings.HasPrefix(ruleID, prefix) {
			return true
		}
	}
	return false
}

func parsePURLPkg(purl string) (name, ver string) {
	if purl == "" {
		return "", ""
	}
	s := purl
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	if strings.HasPrefix(s, "pkg:") {
		s = s[4:]
		if slash := strings.Index(s, "/"); slash >= 0 {
			s = s[slash+1:]
		}
	}
	if at := strings.LastIndex(s, "@"); at >= 0 {
		name = s[:at]
		ver = s[at+1:]
	} else {
		name = s
	}
	return name, ver
}

func formatPackage(purl string) string {
	name, ver := parsePURLPkg(purl)
	if name != "" && ver != "" {
		return name + "@" + ver
	}
	if name != "" {
		return name
	}
	if purl != "" {
		return purl
	}
	return "unknown package"
}

func isVEXSuppressed(status string) bool {
	return status == "not_affected" || status == "fixed"
}

func shouldSuppressSARIF(v dto.VulnerabilityListItem) bool {
	if !isVEXSuppressed(v.VEXStatus) {
		return false
	}
	// Project listings aggregate one row across every affected SBOM. Do not
	// suppress the project result unless every affected SBOM has an active
	// suppressing VEX statement.
	if v.AffectedSBOMs > 0 && v.VEXSuppressedSBOMs < v.AffectedSBOMs {
		return false
	}
	return true
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func isUUIDToken(s string) bool {
	if len(s) != 36 {
		return false
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	return isHexString(s[:8]) && isHexString(s[9:13]) && isHexString(s[14:18]) && isHexString(s[19:23]) && isHexString(s[24:36])
}

// cleanArtifactLocation converts an SBOM ingestion source_file into a stable,
// repository-relative path when possible. Uploaded SBOM paths generated by
// POST /api/v1/sboms/upload carry a random UUID prefix under pushed/; strip
// that ephemeral prefix so repeated CI scans produce stable locations and
// fingerprints. Remote S3 sync URIs and empty/traversal paths have no
// checkout-relative file and return ("", false).
func cleanArtifactLocation(sourceFile string) (string, bool) {
	s := strings.TrimSpace(strings.ReplaceAll(sourceFile, "\\", "/"))
	if s == "" || strings.HasPrefix(s, "pkg:") {
		return "", false
	}

	// Strip uploaded object prefix pushed/<uuid>-<filename> (local or S3 push).
	if idx := strings.Index(s, "pushed/"); idx >= 0 {
		// Only match a path boundary ("pushed/..." or ".../pushed/...").
		if idx == 0 || s[idx-1] == '/' {
			rest := s[idx+len("pushed/"):]
			if len(rest) > 37 && rest[36] == '-' && isUUIDToken(rest[:36]) {
				s = rest[37:]
			}
		}
	}

	// Reject URI schemes (s3://, http://, etc.) and Windows drive letters.
	if strings.Contains(s, "://") || (len(s) >= 2 && s[1] == ':') {
		return "", false
	}

	s = strings.TrimLeft(s, "/")
	if s == "" {
		return "", false
	}
	cleaned := path.Clean(s)
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	return cleaned, true
}

func sarifFindingIdentity(ruleID, purl, artifactURI string, scratch *[]byte) (fingerprint, corrGUID string) {
	b := (*scratch)[:0]
	for i := 0; i < len(ruleID); i++ {
		c := ruleID[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b = append(b, c)
	}
	b = append(b, 0)
	b = append(b, purl...)
	b = append(b, 0)
	b = append(b, artifactURI...)
	*scratch = b

	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), uuid.NewSHA1(sarifFingerprintNamespace, b).String()
}

type sarifRuleState struct {
	id         string
	summary    string
	helpURI    string
	maxLevel   string
	maxCVSS    float32
	fixedHints map[string]struct{}
}

func (rs *sarifRuleState) toRule() SARIFRule {
	shortText := truncateSARIFText(rs.summary, maxSARIFTextRunes)
	fullText := shortText
	var helpB strings.Builder
	helpB.WriteString("Vulnerability ")
	helpB.WriteString(rs.id)
	if rs.summary != "" && rs.summary != rs.id {
		helpB.WriteString(": ")
		helpB.WriteString(rs.summary)
	}
	if len(rs.fixedHints) > 0 {
		hints := make([]string, 0, len(rs.fixedHints))
		for h := range rs.fixedHints {
			hints = append(hints, h)
		}
		sort.Strings(hints)
		helpB.WriteString("\n\nFixed in: ")
		helpB.WriteString(strings.Join(hints, ", "))
	}
	helpText := truncateSARIFText(helpB.String(), maxSARIFTextRunes)

	r := SARIFRule{
		ID:               rs.id,
		Name:             rs.id,
		ShortDescription: &SARIFMultiformatMessageString{Text: shortText},
		FullDescription:  &SARIFMultiformatMessageString{Text: fullText},
		Help:             &SARIFMultiformatMessageString{Text: helpText, Markdown: helpText},
		HelpURI:          rs.helpURI,
		DefaultConfiguration: &SARIFReportingConfiguration{
			Level: rs.maxLevel,
		},
	}
	if secSev := formatSARIFCVSS(rs.maxCVSS); secSev != "" {
		r.Properties = map[string]interface{}{
			"security-severity": secSev,
		}
	}
	return r
}

type sarifWirePartialFingerprints struct {
	BOMHortV1 string `json:"bomhort/v1,omitempty"`
}

type sarifWireProperties struct {
	LocationAvailable  bool    `json:"location_available"`
	PURL               string  `json:"purl,omitempty"`
	CVEID              string  `json:"cve_id,omitempty"`
	Severity           string  `json:"severity,omitempty"`
	CVSSScore          float32 `json:"cvss_score,omitempty"`
	DependencyScope    string  `json:"dependency_scope,omitempty"`
	FixedVersion       string  `json:"fixed_version,omitempty"`
	SourceFile         string  `json:"source_file,omitempty"`
	KEVListed          bool    `json:"kev_listed,omitempty"`
	ExploitAvailable   bool    `json:"exploit_available,omitempty"`
	Reachability       string  `json:"reachability,omitempty"`
	VEXStatus          string  `json:"vex_status,omitempty"`
	AffectedSBOMs      uint64  `json:"affected_sboms,omitempty"`
	VEXSuppressedSBOMs uint64  `json:"vex_suppressed_sboms,omitempty"`
}

type sarifWireResult struct {
	RuleID              string                        `json:"ruleId"`
	Level               string                        `json:"level,omitempty"`
	Message             SARIFMultiformatMessageString `json:"message"`
	Locations           []SARIFLocation               `json:"locations,omitempty"`
	CorrelationGUID     string                        `json:"correlationGuid,omitempty"`
	PartialFingerprints sarifWirePartialFingerprints  `json:"partialFingerprints"`
	Properties          sarifWireProperties           `json:"properties"`
	Suppressions        []SARIFSuppression            `json:"suppressions,omitempty"`
}

// sarifStreamCollector encodes SARIF results row-by-row into a compact JSON
// buffer while aggregating unique rules in O(unique rules) memory.
type sarifStreamCollector struct {
	rules      map[string]*sarifRuleState
	resultsBuf bytes.Buffer
	enc        *json.Encoder
	count      int
	idScratch  []byte
	msgBuf     strings.Builder
	locBuf     [1]SARIFLocation
	supBuf     [1]SARIFSuppression
	wireRes    sarifWireResult
}

func newSARIFStreamCollector(estimated int) *sarifStreamCollector {
	c := &sarifStreamCollector{
		rules:     make(map[string]*sarifRuleState),
		idScratch: make([]byte, 0, 192),
	}
	if estimated > 0 && estimated <= maxSARIFResults {
		c.resultsBuf.Grow(estimated * 256)
	}
	c.enc = json.NewEncoder(&c.resultsBuf)
	c.enc.SetEscapeHTML(false)
	return c
}

func (c *sarifStreamCollector) add(v dto.VulnerabilityListItem) error {
	ruleID := v.VulnID
	if ruleID == "" {
		ruleID = "UNKNOWN"
	}

	summary := strings.TrimSpace(v.Summary)
	if summary == "" {
		summary = ruleID
	}
	level := sarifLevel(v.Severity)
	helpURI := ""
	if hasPublicAdvisoryURI(ruleID, v.AdvisorySource) {
		helpURI = "https://osv.dev/vulnerability/" + ruleID
	}

	rs, ok := c.rules[ruleID]
	if !ok {
		rs = &sarifRuleState{
			id:       ruleID,
			summary:  summary,
			helpURI:  helpURI,
			maxLevel: level,
			maxCVSS:  v.CVSSScore,
		}
		if v.FixedVersion != "" {
			rs.fixedHints = map[string]struct{}{v.FixedVersion: {}}
		}
		c.rules[ruleID] = rs
	} else {
		if rs.summary == ruleID && summary != ruleID {
			rs.summary = summary
		} else if summary != ruleID && summary < rs.summary {
			rs.summary = summary
		}
		if rs.helpURI == "" && helpURI != "" {
			rs.helpURI = helpURI
		}
		if sarifLevelRank(level) > sarifLevelRank(rs.maxLevel) {
			rs.maxLevel = level
		}
		if v.CVSSScore > rs.maxCVSS {
			rs.maxCVSS = v.CVSSScore
		}
		if v.FixedVersion != "" && len(rs.fixedHints) < 5 {
			if rs.fixedHints == nil {
				rs.fixedHints = make(map[string]struct{})
			}
			rs.fixedHints[v.FixedVersion] = struct{}{}
		}
	}

	pkg := formatPackage(v.PURL)
	c.msgBuf.Reset()
	c.msgBuf.WriteString(pkg)
	c.msgBuf.WriteString(" is affected by ")
	c.msgBuf.WriteString(ruleID)
	if v.FixedVersion != "" {
		c.msgBuf.WriteString(" (fixed in: ")
		c.msgBuf.WriteString(v.FixedVersion)
		c.msgBuf.WriteByte(')')
	} else {
		c.msgBuf.WriteString(" (no fix available)")
	}

	artifactURI, hasLocation := cleanArtifactLocation(v.SourceFile)
	fp, corrGUID := sarifFindingIdentity(ruleID, v.PURL, artifactURI, &c.idScratch)

	props := sarifWireProperties{
		LocationAvailable: hasLocation,
		PURL:              v.PURL,
		Severity:          v.Severity,
		CVSSScore:         v.CVSSScore,
		DependencyScope:   v.DependencyScope,
		FixedVersion:      v.FixedVersion,
		KEVListed:         v.KEVListed,
		ExploitAvailable:  v.ExploitAvailable,
	}
	if v.CVEID != "" && v.CVEID != ruleID {
		props.CVEID = v.CVEID
	}
	if v.SourceFile != "" && !hasLocation {
		props.SourceFile = v.SourceFile
	}
	if v.Reachability != "" && v.Reachability != "unknown" {
		props.Reachability = v.Reachability
	}
	if v.AffectedSBOMs > 0 && isVEXSuppressed(v.VEXStatus) && v.VEXSuppressedSBOMs < v.AffectedSBOMs {
		props.VEXStatus = v.VEXStatus
		props.AffectedSBOMs = v.AffectedSBOMs
		props.VEXSuppressedSBOMs = v.VEXSuppressedSBOMs
	}

	c.wireRes = sarifWireResult{
		RuleID:              ruleID,
		Level:               level,
		Message:             SARIFMultiformatMessageString{Text: c.msgBuf.String()},
		CorrelationGUID:     corrGUID,
		PartialFingerprints: sarifWirePartialFingerprints{BOMHortV1: fp},
		Properties:          props,
	}
	if hasLocation {
		c.locBuf[0] = SARIFLocation{
			PhysicalLocation: SARIFPhysicalLocation{
				ArtifactLocation: SARIFArtifactLocation{URI: artifactURI, URIBaseID: "%SRCROOT%"},
			},
		}
		c.wireRes.Locations = c.locBuf[:]
	}
	if shouldSuppressSARIF(v) {
		just := v.VEXJustification
		if just == "" {
			just = v.VEXStatus
		}
		c.supBuf[0] = SARIFSuppression{
			Kind:          "external",
			Justification: just,
		}
		c.wireRes.Suppressions = c.supBuf[:]
	}

	if c.count > 0 {
		c.resultsBuf.WriteByte(',')
	}
	if err := c.enc.Encode(&c.wireRes); err != nil {
		return err
	}
	if b := c.resultsBuf.Bytes(); len(b) > 0 && b[len(b)-1] == '\n' {
		c.resultsBuf.Truncate(len(b) - 1)
	}
	c.count++
	return nil
}

func (c *sarifStreamCollector) sortedRules() []SARIFRule {
	ids := make([]string, 0, len(c.rules))
	for id := range c.rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rules := make([]SARIFRule, 0, len(ids))
	for _, id := range ids {
		rules = append(rules, c.rules[id].toRule())
	}
	return rules
}

func (c *sarifStreamCollector) writeTo(w io.Writer) error {
	envelope := struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Tool    struct {
			Driver SARIFDriver `json:"driver"`
		} `json:"-"`
	}{
		Schema:  sarifSchemaURI,
		Version: sarifSchemaVersion,
	}
	driver := SARIFDriver{
		Name:           sarifToolName,
		Version:        version,
		InformationURI: sarifInfoURI,
		Rules:          c.sortedRules(),
	}

	schemaJSON, err := json.Marshal(envelope.Schema)
	if err != nil {
		return err
	}
	verJSON, err := json.Marshal(envelope.Version)
	if err != nil {
		return err
	}
	driverJSON, err := json.Marshal(driver)
	if err != nil {
		return err
	}

	if _, err := io.WriteString(w, `{"$schema":`); err != nil {
		return err
	}
	if _, err := w.Write(schemaJSON); err != nil {
		return err
	}
	if _, err := io.WriteString(w, `,"version":`); err != nil {
		return err
	}
	if _, err := w.Write(verJSON); err != nil {
		return err
	}
	if _, err := io.WriteString(w, `,"runs":[{"tool":{"driver":`); err != nil {
		return err
	}
	if _, err := w.Write(driverJSON); err != nil {
		return err
	}
	if _, err := io.WriteString(w, `},"results":[`); err != nil {
		return err
	}
	if _, err := w.Write(c.resultsBuf.Bytes()); err != nil {
		return err
	}
	_, err = io.WriteString(w, `]}]}`)
	return err
}

func parseSARIFPagination(r *http.Request) (limit, offset int, errMsg string) {
	q := r.URL.Query()
	limit = maxSARIFResults
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > maxSARIFResults {
			return 0, 0, "Invalid limit (expected integer between 1 and " + strconv.Itoa(maxSARIFResults) + ")"
		}
		limit = v
	}
	offset = 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			return 0, 0, "Invalid offset (expected non-negative integer)"
		}
		offset = v
	}
	return limit, offset, ""
}

func setSARIFHeaders(w http.ResponseWriter, r *http.Request, filename string, hasMore bool, limit, offset int) {
	w.Header().Set("Content-Type", sarifContentType)
	if filename != "" {
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Has-More", strconv.FormatBool(hasMore))
	if hasMore {
		q := r.URL.Query()
		q.Set("limit", strconv.Itoa(limit))
		q.Set("offset", strconv.Itoa(offset+limit))
		nextURL := r.URL.Path + "?" + q.Encode()
		w.Header().Set("Link", `<`+nextURL+`>; rel="next"`)
	}
}

func writeSARIFSlice(w http.ResponseWriter, r *http.Request, items []dto.VulnerabilityListItem, filename string, limit, offset int) {
	start := min(offset, len(items))
	end := min(start+limit, len(items))
	hasMore := end < len(items)
	page := items[start:end]

	col := newSARIFStreamCollector(len(page))
	for _, it := range page {
		if err := col.add(it); err != nil {
			logRequestErrorf(r, "ERROR: build SARIF: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to encode SARIF report")
			return
		}
	}

	setSARIFHeaders(w, r, filename, hasMore, limit, offset)
	w.WriteHeader(http.StatusOK)
	if err := col.writeTo(w); err != nil {
		log.Printf("WARNING: write SARIF: %v", err)
	}
}

func writeSARIF(w http.ResponseWriter, status int, items []dto.VulnerabilityListItem) {
	col := newSARIFStreamCollector(len(items))
	for _, it := range items {
		if err := col.add(it); err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to encode SARIF report")
			return
		}
	}
	w.Header().Set("Content-Type", sarifContentType)
	w.WriteHeader(status)
	if err := col.writeTo(w); err != nil {
		log.Printf("WARNING: write SARIF: %v", err)
	}
}

// Package kev downloads, parses, and syncs the CISA Known Exploited
// Vulnerabilities (KEV) catalogue into ClickHouse.
//
// The catalogue is published as a single JSON document (~1 MB, ~1,300 entries)
// with no authentication required. For air-gapped deployments, the feed URL can
// point to an internal https:// mirror or a local file:// path.
package kev

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	json "github.com/goccy/go-json"
)

// SourceCISA is the source identifier stored in kev_catalog.source for the
// CISA KEV catalogue.
const SourceCISA = "cisa"

// DefaultFeedURL is CISA's official GitHub mirror of the KEV JSON feed.
// Serving it from raw.githubusercontent.com matches exploit.DefaultURLs and
// avoids Akamai HTTP 403 rejections that www.cisa.gov returns to automated
// clients on some networks.
const DefaultFeedURL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"

// ErrEmpty is returned when a KEV feed parses as valid JSON but contains no
// valid CVE entries. Persisting an empty feed would wipe the previous snapshot.
var ErrEmpty = errors.New("KEV catalogue contains no valid CVE entries")

var cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// NormalizeCVE returns the upper-cased CVE identifier, or false if s is not a
// valid CVE id.
func NormalizeCVE(s string) (string, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if !cvePattern.MatchString(s) {
		return "", false
	}
	return s, true
}

// Entry is one parsed vulnerability entry from the CISA KEV catalogue.
type Entry struct {
	Source             string
	CVEID              string
	DateAdded          time.Time
	DueDate            time.Time
	KnownRansomwareUse bool
	RequiredAction     string
}

// Catalog is a parsed KEV feed document.
type Catalog struct {
	CatalogVersion string
	DateReleased   string
	Entries        []Entry
}

type rawCatalog struct {
	CatalogVersion  string     `json:"catalogVersion"`
	DateReleased    string     `json:"dateReleased"`
	Vulnerabilities []rawEntry `json:"vulnerabilities"`
}

type rawEntry struct {
	CVEID                      string `json:"cveID"`
	DateAdded                  string `json:"dateAdded"`
	DueDate                    string `json:"dueDate"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
	RequiredAction             string `json:"requiredAction"`
}

const maxRequiredAction = 1000

func cleanText(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxRunes {
		s = string(r[:maxRunes])
	}
	return s
}

func parseDate(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, errors.New("empty date")
	}
	t, err := time.Parse("2006-01-02", raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// ParseCISA reads a CISA KEV JSON document and returns the normalized Catalog.
// Entries with malformed CVE identifiers are skipped; entries with missing or
// unparseable dateAdded/dueDate are kept with zero timestamps so the CVE does
// not silently lose its KEV flag. Duplicate CVE IDs are deduplicated
// deterministically, keeping the first valid occurrence sorted by CVEID.
func ParseCISA(r io.Reader) (*Catalog, error) {
	var raw rawCatalog
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return nil, fmt.Errorf("parse CISA KEV JSON: %w", err)
	}

	seen := make(map[string]struct{}, len(raw.Vulnerabilities))
	entries := make([]Entry, 0, len(raw.Vulnerabilities))
	for _, v := range raw.Vulnerabilities {
		cve, ok := NormalizeCVE(v.CVEID)
		if !ok {
			continue
		}
		if _, dup := seen[cve]; dup {
			continue
		}
		added, _ := parseDate(v.DateAdded)
		due, _ := parseDate(v.DueDate)
		seen[cve] = struct{}{}
		entries = append(entries, Entry{
			Source:             SourceCISA,
			CVEID:              cve,
			DateAdded:          added,
			DueDate:            due,
			KnownRansomwareUse: strings.EqualFold(strings.TrimSpace(v.KnownRansomwareCampaignUse), "Known"),
			RequiredAction:     cleanText(v.RequiredAction, maxRequiredAction),
		})
	}

	if len(entries) == 0 {
		return nil, ErrEmpty
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].CVEID < entries[j].CVEID
	})

	return &Catalog{
		CatalogVersion: strings.TrimSpace(raw.CatalogVersion),
		DateReleased:   strings.TrimSpace(raw.DateReleased),
		Entries:        entries,
	}, nil
}

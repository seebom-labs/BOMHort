// Package epss reads the daily EPSS (Exploit Prediction Scoring System) feed
// of FIRST: for every published CVE, the probability that it is exploited in
// the wild within the next 30 days, and that score's percentile among all
// CVEs (#64).
//
// The feed is one gzip-compressed CSV a day, about 3 MB:
//
//	#model_version:v2026.06.15,score_date:2026-12-09T12:00:20Z
//	cve,epss,percentile
//	CVE-1999-0001,0.04753,0.92205
//
// The REST API is not used: it is meant for single lookups, while the
// cve-refresher needs every score once a day.
package epss

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/exploit"
)

// DefaultURL is the newest daily feed. It redirects to the dated file
// (epss_scores-YYYY-MM-DD.csv.gz); the epss.cyentia.com address named in
// older documentation redirects here.
const DefaultURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

// The feed is held in memory while it is parsed and stored, so both caps
// keep the refresher well inside its pod limit (512 MiB in the chart). Today
// the feed is about 13 MB decompressed with 425,000 CVEs; the download itself
// is capped by exploit.MaxIndexBytes.
const (
	// MaxUncompressedBytes caps the decompressed feed.
	MaxUncompressedBytes = 32 << 20
	// MaxScores caps the number of scores in one feed.
	MaxScores = 750_000
)

// Score is the EPSS score of one CVE.
type Score struct {
	CVEID string
	// Score is the probability of exploitation in the next 30 days, 0-1.
	Score float32
	// Percentile ranks Score among all scored CVEs, 0-1.
	Percentile float32
}

// Snapshot is one day of the feed.
type Snapshot struct {
	// ModelVersion names the EPSS model ("v2026.06.15"). Scores of
	// different models are not comparable.
	ModelVersion string
	// Date is the score date (UTC midnight).
	Date   time.Time
	Scores []Score
}

// ErrTooLarge is returned when the decompressed feed exceeds
// MaxUncompressedBytes or holds more than MaxScores scores.
var ErrTooLarge = errors.New("EPSS feed exceeds size limit")

// Parse reads a gzip-compressed feed. Any malformed line fails the whole
// feed: a partial day would replace a complete one.
func Parse(r io.Reader) (*Snapshot, error) {
	return parse(r, MaxUncompressedBytes, MaxScores)
}

func parse(r io.Reader, maxBytes int64, maxScores int) (*Snapshot, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("not a gzip stream: %w", err)
	}
	defer zr.Close()
	return parseCSV(&limitedReader{r: zr, left: maxBytes}, maxScores)
}

func parseCSV(r io.Reader, maxScores int) (*Snapshot, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 64<<10)

	if !sc.Scan() {
		return nil, fmt.Errorf("empty feed: %w", scanErr(sc))
	}
	snap, err := parseHeader(sc.Text())
	if err != nil {
		return nil, err
	}
	if !sc.Scan() {
		return nil, fmt.Errorf("missing column header: %w", scanErr(sc))
	}
	if h := strings.TrimSpace(sc.Text()); h != "cve,epss,percentile" {
		return nil, fmt.Errorf("unexpected column header %q", h)
	}

	seen := make(map[string]struct{}, 1<<19)
	line := 2
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		s, err := parseRow(text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if _, dup := seen[s.CVEID]; dup {
			return nil, fmt.Errorf("line %d: duplicate %s", line, s.CVEID)
		}
		if len(snap.Scores) == maxScores {
			return nil, fmt.Errorf("more than %d scores: %w", maxScores, ErrTooLarge)
		}
		seen[s.CVEID] = struct{}{}
		snap.Scores = append(snap.Scores, s)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(snap.Scores) == 0 {
		return nil, errors.New("feed has no scores")
	}
	return snap, nil
}

// scanErr is the scanner's error, or io.ErrUnexpectedEOF at a clean end.
func scanErr(sc *bufio.Scanner) error {
	if err := sc.Err(); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

// parseHeader reads "#model_version:v2026.06.15,score_date:2026-12-09T12:00:20Z".
func parseHeader(text string) (*Snapshot, error) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "#") {
		return nil, fmt.Errorf("missing metadata line, got %q", truncate(text))
	}
	snap := &Snapshot{}
	for _, field := range strings.Split(text[1:], ",") {
		key, value, ok := strings.Cut(field, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "model_version":
			snap.ModelVersion = strings.TrimSpace(value)
		case "score_date":
			t, err := time.Parse(time.RFC3339, strings.TrimSpace(value))
			if err != nil {
				return nil, fmt.Errorf("invalid score_date %q", truncate(value))
			}
			t = t.UTC()
			snap.Date = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
		}
	}
	if snap.ModelVersion == "" || len(snap.ModelVersion) > 64 {
		return nil, errors.New("metadata line has no valid model_version")
	}
	if snap.Date.IsZero() {
		return nil, errors.New("metadata line has no score_date")
	}
	return snap, nil
}

func parseRow(text string) (Score, error) {
	parts := strings.Split(text, ",")
	if len(parts) != 3 {
		return Score{}, fmt.Errorf("want 3 fields, got %d", len(parts))
	}
	cve, ok := exploit.NormalizeCVE(parts[0])
	if !ok {
		return Score{}, fmt.Errorf("invalid CVE id %q", truncate(parts[0]))
	}
	score, err := probability(parts[1])
	if err != nil {
		return Score{}, fmt.Errorf("%s epss: %w", cve, err)
	}
	pct, err := probability(parts[2])
	if err != nil {
		return Score{}, fmt.Errorf("%s percentile: %w", cve, err)
	}
	return Score{CVEID: cve, Score: score, Percentile: pct}, nil
}

// probability parses a value in [0, 1].
func probability(s string) (float32, error) {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 32)
	if err != nil || !(f >= 0 && f <= 1) { // also NaN
		return 0, fmt.Errorf("want a number in [0, 1], got %q", truncate(s))
	}
	return float32(f), nil
}

func truncate(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

type limitedReader struct {
	r    io.Reader
	left int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		var one [1]byte
		if n, _ := l.r.Read(one[:]); n > 0 {
			return 0, ErrTooLarge
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

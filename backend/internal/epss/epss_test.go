package epss

import (
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
	"time"
)

func gz(t *testing.T, s string) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

const header = "#model_version:v2026.06.15,score_date:2026-12-09T12:00:20Z\ncve,epss,percentile\n"

func TestParseFeed(t *testing.T) {
	snap, err := Parse(gz(t, header+"CVE-1999-0001,0.04753,0.92205\ncve-2024-45338,0.00042,0.11\n\nCVE-2021-44228,1,1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if snap.ModelVersion != "v2026.06.15" {
		t.Errorf("model = %q", snap.ModelVersion)
	}
	if want := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC); !snap.Date.Equal(want) {
		t.Errorf("date = %v, want %v", snap.Date, want)
	}
	want := []Score{
		{CVEID: "CVE-1999-0001", Score: 0.04753, Percentile: 0.92205},
		{CVEID: "CVE-2024-45338", Score: 0.00042, Percentile: 0.11},
		{CVEID: "CVE-2021-44228", Score: 1, Percentile: 1},
	}
	if len(snap.Scores) != len(want) {
		t.Fatalf("scores = %+v", snap.Scores)
	}
	for i := range want {
		if snap.Scores[i] != want[i] {
			t.Errorf("score %d = %+v, want %+v", i, snap.Scores[i], want[i])
		}
	}
}

// Any malformed line fails the whole feed: storing part of a day would make
// it the newest day and hide every score it lost.
func TestParseRejectsMalformedFeeds(t *testing.T) {
	for name, body := range map[string]string{
		"no metadata":        "cve,epss,percentile\nCVE-1999-0001,0.1,0.2\n",
		"no model":           "#score_date:2026-12-09T12:00:20Z\ncve,epss,percentile\nCVE-1999-0001,0.1,0.2\n",
		"no date":            "#model_version:v1\ncve,epss,percentile\nCVE-1999-0001,0.1,0.2\n",
		"bad date":           "#model_version:v1,score_date:yesterday\ncve,epss,percentile\nCVE-1999-0001,0.1,0.2\n",
		"other columns":      "#model_version:v1,score_date:2026-12-09T12:00:20Z\ncve,score\nCVE-1999-0001,0.1\n",
		"no scores":          header,
		"not a CVE":          header + "GHSA-xxxx-yyyy-zzzz,0.1,0.2\n",
		"score above 1":      header + "CVE-1999-0001,1.5,0.2\n",
		"negative":           header + "CVE-1999-0001,0.1,-0.2\n",
		"not a number":       header + "CVE-1999-0001,NaN,0.2\n",
		"missing field":      header + "CVE-1999-0001,0.1\n",
		"duplicate":          header + "CVE-1999-0001,0.1,0.2\nCVE-1999-0001,0.3,0.4\n",
		"truncated header":   "#model_version:v1,score_date:2026-12-09T12:00:20Z\n",
		"formula injection":  header + "=HYPERLINK(1),0.1,0.2\n",
		"extra field":        header + "CVE-1999-0001,0.1,0.2,x\n",
		"overlong model":     "#model_version:" + strings.Repeat("v", 65) + ",score_date:2026-12-09T12:00:20Z\ncve,epss,percentile\nCVE-1999-0001,0.1,0.2\n",
		"empty":              "",
		"infinite score":     header + "CVE-1999-0001,Inf,0.2\n",
		"exponent above one": header + "CVE-1999-0001,1e3,0.2\n",
		"bad among good":     header + "CVE-1999-0001,0.1,0.2\nCVE-1999-0002,0.1\nCVE-1999-0003,0.3,0.4\n",
	} {
		if _, err := Parse(gz(t, body)); err == nil {
			t.Errorf("%s: parsed, want an error", name)
		}
	}
}

func TestParseRejectsPlainCSV(t *testing.T) {
	if _, err := Parse(strings.NewReader(header + "CVE-1999-0001,0.1,0.2\n")); err == nil {
		t.Error("uncompressed feed parsed, want an error")
	}
}

// The decompressed feed is capped, so a small download cannot expand into
// more than the refresher's memory holds. Blank lines are skipped by the
// parser, so only the byte cap stops this one.
func TestParseRejectsAFeedAboveTheByteCap(t *testing.T) {
	line := strings.Repeat(" ", 1023) + "\n"
	body := header + "CVE-1999-0001,0.1,0.2\n" + strings.Repeat(line, MaxUncompressedBytes/len(line)+1)
	if _, err := Parse(gz(t, body)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}

func TestParseCapsTheNumberOfScores(t *testing.T) {
	three := header + "CVE-1999-0001,0.1,0.2\nCVE-1999-0002,0.1,0.2\nCVE-1999-0003,0.1,0.2\n"
	if _, err := parse(gz(t, three), MaxUncompressedBytes, 2); !errors.Is(err, ErrTooLarge) {
		t.Errorf("3 scores with a cap of 2: err = %v, want ErrTooLarge", err)
	}
	snap, err := parse(gz(t, three), MaxUncompressedBytes, 3)
	if err != nil || len(snap.Scores) != 3 {
		t.Errorf("3 scores with a cap of 3: err = %v", err)
	}
}

func TestParseCapsTheUncompressedSize(t *testing.T) {
	r := &limitedReader{r: strings.NewReader("abcdef"), left: 4}
	buf := make([]byte, 16)
	n, _ := r.Read(buf)
	if n != 4 {
		t.Fatalf("read %d bytes, want 4", n)
	}
	if _, err := r.Read(buf); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
	exact := &limitedReader{r: strings.NewReader("abcd"), left: 4}
	_, _ = exact.Read(buf)
	if _, err := exact.Read(buf); err == nil || errors.Is(err, ErrTooLarge) {
		t.Errorf("exactly at the limit: err = %v, want io.EOF", err)
	}
}

package osv

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"testing"
)

func TestValidatePURL(t *testing.T) {
	tests := []struct {
		purl string
		want bool
	}{
		// Issue #674 examples
		{`cpe:2.3:a:acme:w:1.0:*:*:*:*:*:*:*`, false},
		{`pkg:npm/@1.0.0`, false},
		{`pkg:npm/x@1?1bad=v`, false},

		// Other malformed inputs
		{`not-a-purl`, false},
		{`pkg:`, false},
		{`pkg:npm`, false},
		{`pkg:npm/`, false},
		{`pkg:npm/ns/@1.0.0`, false},
		{`pkg:npm/ns/`, false},
		{`pkg:123/foo@1.0.0`, false},
		{`pkg:npm/foo@1.0.0?badpair`, false},
		{`pkg:npm/foo@1.0.0?=val`, false},
		{`pkg:npm/foo@1.0.0?a=1&2bad=v`, false},
		{"pkg:npm/foo\nbar@1.0.0", false},
		{`pkg:npm/@scope/name`, false},
		{`PKG:npm/lodash@4.17.20`, false},

		// Valid PURLs
		{`pkg:npm/lodash@4.17.20`, true},
		{`pkg:npm/%40scope/name@1.0.0`, true},
		{`pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12`, true},
		{`pkg:golang/github.com/gin-gonic/gin@v1.9.1#sub/path`, true},
		{`pkg:oci/alpine@sha256:abcdef?repository_url=docker.io/library/alpine&tag=3.18`, true},
		{`pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?classifier=sources&type=jar`, true},
		{`pkg:apk/wolfi/openssl@3.1.4-r2?arch=x86_64&distro=wolfi`, true},
		{`pkg:generic/openssl@1.1.1k?vcs_url=git+https://user@host/repo`, true},
		{`pkg://npm/lodash@4.17.20`, true},
		{`pkg:npm/foo@1.0.0?arch=amd64&`, true},
		{`pkg:npm/foo@1.0.0?a=b=c`, true},
		{`pkg:npm/foo@1.0.0?foo_bar.baz-1=val`, true},
		{`pkg:pypi/Django@4.2.0`, true},
		{`pkg:cargo/serde@1.0.193`, true},
		{`pkg:npm/lodash`, true},
		{`pkg:npm/foo@1.0.0#dir?not=qualifier`, true},
	}

	for _, tc := range tests {
		got, reason := ValidatePURL(tc.purl)
		if got != tc.want {
			t.Errorf("ValidatePURL(%q) = (%v, %q), want %v", tc.purl, got, reason, tc.want)
		}
		if !got && reason == "" {
			t.Errorf("ValidatePURL(%q) returned empty reason for invalid purl", tc.purl)
		}
	}
}

func TestQueryBatchChunked_SkipsMalformedBeforeQuerying(t *testing.T) {
	input := []string{
		"",
		"pkg:npm/lodash@4.17.20",
		"cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*",
		"pkg:npm/@1.0.0",
		"pkg:npm/x@1?1bad=v",
		"pkg:npm/safe@1.0.0",
	}

	var sent [][]string
	query := func(_ context.Context, batch []string) (*BatchResponse, error) {
		sent = append(sent, append([]string(nil), batch...))
		resp := &BatchResponse{Results: make([]QueryResult, len(batch))}
		for i, p := range batch {
			if p == "pkg:npm/lodash@4.17.20" {
				resp.Results[i].Vulns = []VulnEntry{{ID: "GHSA-35jh-r3h4-6jhm"}}
			}
		}
		return resp, nil
	}

	res, err := QueryBatchChunked(context.Background(), query, input, 1000)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantSent := [][]string{{"pkg:npm/lodash@4.17.20", "pkg:npm/safe@1.0.0"}}
	if !reflect.DeepEqual(sent, wantSent) {
		t.Fatalf("sent batches = %v, want %v", sent, wantSent)
	}
	if res.Checked != 2 {
		t.Errorf("Checked = %d, want 2", res.Checked)
	}
	if len(res.Skipped) != 3 {
		t.Fatalf("Skipped = %+v, want 3 entries", res.Skipped)
	}
	if len(res.Failed) != 0 {
		t.Errorf("Failed = %v, want empty", res.Failed)
	}
	if len(res.Results) != len(input) {
		t.Fatalf("len(Results) = %d, want %d", len(res.Results), len(input))
	}
	if got := res.Results[1].Vulns; len(got) != 1 || got[0].ID != "GHSA-35jh-r3h4-6jhm" {
		t.Errorf("Results[1].Vulns = %+v, want GHSA-35jh-r3h4-6jhm", got)
	}
}

func TestQueryBatchChunked_SplitsOn400AndIsolatesBadPURLs(t *testing.T) {
	bad1 := "pkg:npm/bad-one@1.0.0"
	bad2 := "pkg:npm/bad-two@1.0.0"
	vuln := "pkg:npm/lodash@4.17.20"
	input := []string{
		"pkg:npm/a@1.0.0",
		bad1,
		vuln,
		"pkg:npm/b@1.0.0",
		"pkg:npm/c@1.0.0",
		bad2,
		"pkg:npm/d@1.0.0",
	}

	query := func(_ context.Context, batch []string) (*BatchResponse, error) {
		for _, p := range batch {
			if p == bad1 || p == bad2 {
				return nil, &APIError{StatusCode: http.StatusBadRequest, Body: `{"code":3,"message":"bad query"}`}
			}
		}
		resp := &BatchResponse{Results: make([]QueryResult, len(batch))}
		for i, p := range batch {
			if p == vuln {
				resp.Results[i].Vulns = []VulnEntry{{ID: "GHSA-35jh-r3h4-6jhm"}}
			}
		}
		return resp, nil
	}

	res, err := QueryBatchChunked(context.Background(), query, input, 1000)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Checked != 5 {
		t.Errorf("Checked = %d, want 5", res.Checked)
	}
	if len(res.Failed) != 0 {
		t.Errorf("Failed = %v, want empty", res.Failed)
	}
	var skippedPURLs []string
	for _, s := range res.Skipped {
		skippedPURLs = append(skippedPURLs, s.PURL)
	}
	if !slices.Equal(skippedPURLs, []string{bad1, bad2}) {
		t.Errorf("Skipped = %v, want [%s %s]", skippedPURLs, bad1, bad2)
	}
	if got := res.Results[2].Vulns; len(got) != 1 || got[0].ID != "GHSA-35jh-r3h4-6jhm" {
		t.Errorf("Results[2].Vulns = %+v, want GHSA-35jh-r3h4-6jhm", got)
	}
}

func TestQueryBatchChunked_Non400FailurePreservesOtherChunks(t *testing.T) {
	input := []string{
		"pkg:npm/a@1.0.0",
		"pkg:npm/b@1.0.0",
		"pkg:npm/c@1.0.0",
		"pkg:npm/d@1.0.0",
	}

	call := 0
	query := func(_ context.Context, batch []string) (*BatchResponse, error) {
		call++
		if call == 1 {
			return nil, &APIError{StatusCode: http.StatusInternalServerError, Body: "boom"}
		}
		resp := &BatchResponse{Results: make([]QueryResult, len(batch))}
		resp.Results[1].Vulns = []VulnEntry{{ID: "GHSA-ok"}}
		return resp, nil
	}

	res, err := QueryBatchChunked(context.Background(), query, input, 2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Checked != 2 {
		t.Errorf("Checked = %d, want 2", res.Checked)
	}
	if !slices.Equal(res.Failed, []string{"pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"}) {
		t.Errorf("Failed = %v, want first chunk", res.Failed)
	}
	if len(res.Results[3].Vulns) != 1 || res.Results[3].Vulns[0].ID != "GHSA-ok" {
		t.Errorf("Results[3].Vulns = %+v, want GHSA-ok", res.Results[3].Vulns)
	}
}

func TestQueryBatchChunked_ContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := QueryBatchChunked(ctx, func(context.Context, []string) (*BatchResponse, error) {
		t.Fatal("query must not be called when ctx is already cancelled")
		return nil, nil
	}, []string{"pkg:npm/a@1.0.0"}, 10)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

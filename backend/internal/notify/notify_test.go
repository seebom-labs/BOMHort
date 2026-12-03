package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goccy/go-json"
	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func envMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestParseValidation(t *testing.T) {
	env := envMap(map[string]string{
		"SLACK_URL":   "https://hooks.slack.com/services/T00/B00/XXX",
		"WEBHOOK_URL": "https://siem.example.com/hook",
		"WEBHOOK_SEC": "super-secret-key",
	})

	t.Run("valid multi-rule config with singular and plural fields", func(t *testing.T) {
		raw := `{
			"rules": [
				{
					"name": "crit-prod",
					"event": "finding.new",
					"filter": {
						"severity": "critical",
						"project": "payment-*",
						"cluster": ["prod-eu", "prod-us"],
						"origin": "cluster-scan"
					},
					"target": {
						"name": "secops-slack",
						"type": "slack",
						"url_env": "SLACK_URL"
					}
				},
				{
					"name": "disabled-rule",
					"enabled": false,
					"events": ["sbom.ingested"],
					"targets": [{"type": "webhook", "url_env": "MISSING_OK_BECAUSE_DISABLED"}]
				},
				{
					"name": "kev-webhook",
					"events": ["finding.kev", "policy.violation"],
					"filter": {"kev": true},
					"targets": [{
						"name": "siem",
						"type": "webhook",
						"url_env": "WEBHOOK_URL",
						"secret_env": "WEBHOOK_SEC"
					}]
				}
			]
		}`
		rs, err := Parse([]byte(raw), ParseOptions{LookupEnv: env})
		if err != nil {
			t.Fatalf("Parse failed: %v", err)
		}
		if len(rs.Rules) != 2 {
			t.Fatalf("expected 2 enabled rules, got %d", len(rs.Rules))
		}
		if !rs.Rules[0].Filter.Severities["CRITICAL"] {
			t.Errorf("expected CRITICAL severity normalised")
		}
		if rs.Rules[1].Targets[0].Secret != "super-secret-key" {
			t.Errorf("expected secret resolved from env")
		}
	})

	t.Run("rejects inline plaintext secret", func(t *testing.T) {
		raw := `{"rules":[{"name":"r1","event":"finding.new","target":{"type":"webhook","url_env":"WEBHOOK_URL","secret":"plaintext"}}]}`
		if _, err := Parse([]byte(raw), ParseOptions{LookupEnv: env}); err == nil || !strings.Contains(err.Error(), "inline secret") {
			t.Fatalf("expected inline secret error, got %v", err)
		}
	})

	t.Run("rejects insecure http by default", func(t *testing.T) {
		raw := `{"rules":[{"name":"r1","event":"finding.new","target":{"type":"webhook","url":"http://example.com/hook"}}]}`
		if _, err := Parse([]byte(raw), ParseOptions{LookupEnv: env}); err == nil || !strings.Contains(err.Error(), "https://") {
			t.Fatalf("expected https error, got %v", err)
		}
	})

	t.Run("rejects embedded credentials in URL", func(t *testing.T) {
		raw := `{"rules":[{"name":"r1","event":"finding.new","target":{"type":"webhook","url":"https://user:pass@example.com/hook"}}]}`
		if _, err := Parse([]byte(raw), ParseOptions{LookupEnv: env}); err == nil || !strings.Contains(err.Error(), "credentials") {
			t.Fatalf("expected embedded credentials error, got %v", err)
		}
	})

	t.Run("rejects url and url_env together", func(t *testing.T) {
		raw := `{"rules":[{"name":"r1","event":"finding.new","target":{"type":"webhook","url":"https://a.example/h","url_env":"WEBHOOK_URL"}}]}`
		if _, err := Parse([]byte(raw), ParseOptions{LookupEnv: env}); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Fatalf("expected mutually exclusive error, got %v", err)
		}
	})

	t.Run("rejects secret_env on slack target", func(t *testing.T) {
		raw := `{"rules":[{"name":"r1","event":"finding.new","target":{"type":"slack","url_env":"SLACK_URL","secret_env":"WEBHOOK_SEC"}}]}`
		if _, err := Parse([]byte(raw), ParseOptions{LookupEnv: env}); err == nil || !strings.Contains(err.Error(), "only supported for webhook") {
			t.Fatalf("expected webhook-only secret_env error, got %v", err)
		}
	})

	t.Run("rejects missing url_env unless dry-run", func(t *testing.T) {
		raw := `{"rules":[{"name":"r1","event":"finding.new","target":{"type":"slack","url_env":"UNSET_VAR"}}]}`
		if _, err := Parse([]byte(raw), ParseOptions{LookupEnv: env}); err == nil {
			t.Fatal("expected error for unset url_env")
		}
		rs, err := Parse([]byte(raw), ParseOptions{LookupEnv: env, ForceDryRun: true})
		if err != nil {
			t.Fatalf("dry-run should allow unset url_env, got %v", err)
		}
		if len(rs.Rules) != 1 || !rs.Rules[0].DryRun {
			t.Fatalf("expected dry-run rule, got %+v", rs)
		}
	})

	t.Run("rejects invalid event, severity, origin, duplicate name", func(t *testing.T) {
		cases := []string{
			`{"rules":[{"name":"r1","event":"unknown.event","target":{"type":"slack","url_env":"SLACK_URL"}}]}`,
			`{"rules":[{"name":"r1","event":"finding.new","filter":{"severity":"SEVERE"},"target":{"type":"slack","url_env":"SLACK_URL"}}]}`,
			`{"rules":[{"name":"r1","event":"finding.new","filter":{"origin":"bogus"},"target":{"type":"slack","url_env":"SLACK_URL"}}]}`,
			`{"rules":[{"name":"dup","event":"finding.new","target":{"type":"slack","url_env":"SLACK_URL"}},{"name":"dup","event":"sbom.ingested","target":{"type":"slack","url_env":"SLACK_URL"}}]}`,
		}
		for _, tc := range cases {
			if _, err := Parse([]byte(tc), ParseOptions{LookupEnv: env}); err == nil {
				t.Errorf("expected parse error for %s", tc)
			}
		}
	})
}

func TestDispatch_CriticalFindingExactlyOnePerTarget(t *testing.T) {
	var slackHits, teamsHits, webhookHits atomic.Int32
	var gotSig string
	var gotEvent string
	var gotWebhookBody []byte
	var mu sync.Mutex

	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slackHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer slackSrv.Close()

	teamsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		teamsHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer teamsSrv.Close()

	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotSig = r.Header.Get("X-BOMHort-Signature")
		gotEvent = r.Header.Get("X-BOMHort-Event")
		gotWebhookBody = body
		mu.Unlock()
		webhookHits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer webhookSrv.Close()

	secret := "test-hmac-secret"
	env := envMap(map[string]string{
		"SLACK_URL":      slackSrv.URL,
		"TEAMS_URL":      teamsSrv.URL,
		"WEBHOOK_URL":    webhookSrv.URL,
		"WEBHOOK_SECRET": secret,
	})

	// Two overlapping rules both match a critical KEV finding on payment-api
	// and point at the same targets — must still emit exactly 1 message per target.
	rulesJSON := `{
		"rules": [
			{
				"name": "prod-critical",
				"events": ["finding.new", "finding.kev"],
				"filter": {"severity": ["CRITICAL"], "projects": ["payment-*"], "clusters": ["prod-*"], "origins": ["cluster-scan"]},
				"targets": [
					{"name": "slack-secops", "type": "slack", "url_env": "SLACK_URL"},
					{"name": "teams-secops", "type": "teams", "url_env": "TEAMS_URL"},
					{"name": "siem", "type": "webhook", "url_env": "WEBHOOK_URL", "secret_env": "WEBHOOK_SECRET"}
				]
			},
			{
				"name": "all-kev",
				"events": ["finding.kev"],
				"filter": {"kev": true},
				"targets": [
					{"name": "slack-dup", "type": "slack", "url_env": "SLACK_URL"}
				]
			}
		]
	}`

	rs, err := Parse([]byte(rulesJSON), ParseOptions{LookupEnv: env, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	d := NewDispatcher(func() *RuleSet { return rs }, DispatcherOptions{
		Logger: func(string, ...any) {},
	})

	// Same critical finding across two SBOM versions of the same project, plus one non-matching LOW finding.
	critV1 := models.Vulnerability{
		SBOMID:       uuid.New(),
		VulnID:       "GHSA-crit-1111",
		Aliases:      []string{"CVE-2026-9999"},
		Severity:     "CRITICAL",
		PURL:         "pkg:golang/example.com/lib@v1.0.0",
		FixedVersion: "v1.0.1",
		Summary:      "Remote code execution",
		Project:      "payment-api",
		Cluster:      "prod-eu",
		Namespace:    "payments",
	}
	critV2 := critV1
	critV2.SBOMID = uuid.New()
	lowV := critV1
	lowV.VulnID = "GHSA-low-2222"
	lowV.Severity = "LOW"

	var events []Event
	events = append(events, EventsForVulnerability(critV1, "cluster-scan", true)...)
	events = append(events, EventsForVulnerability(critV2, "cluster-scan", true)...)
	events = append(events, EventsForVulnerability(lowV, "cluster-scan", false)...)

	res := d.Dispatch(context.Background(), events)
	if res.Delivered != 3 || res.Failed != 0 {
		t.Fatalf("Dispatch result = %+v, want Delivered=3 Failed=0", res)
	}
	if slackHits.Load() != 1 || teamsHits.Load() != 1 || webhookHits.Load() != 1 {
		t.Fatalf("hits slack=%d teams=%d webhook=%d, want 1 each", slackHits.Load(), teamsHits.Load(), webhookHits.Load())
	}

	// Re-dispatching the same finding produces 0 additional deliveries.
	res2 := d.Dispatch(context.Background(), EventsForVulnerability(critV1, "cluster-scan", true))
	if res2.Delivered != 0 || res2.Deduplicated == 0 {
		t.Fatalf("second Dispatch = %+v, want 0 delivered and deduplicated > 0", res2)
	}

	// Verify HMAC signature and minimal payload contents.
	mu.Lock()
	defer mu.Unlock()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(gotWebhookBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Errorf("X-BOMHort-Signature = %q, want %q", gotSig, wantSig)
	}
	if gotEvent != string(EventFindingKEV) {
		t.Errorf("X-BOMHort-Event = %q, want %q", gotEvent, EventFindingKEV)
	}
	var payload map[string]any
	if err := json.Unmarshal(gotWebhookBody, &payload); err != nil {
		t.Fatalf("invalid webhook JSON: %v", err)
	}
	for _, forbidden := range []string{"packages", "osv_json", "raw_sbom"} {
		if _, ok := payload[forbidden]; ok {
			t.Errorf("webhook payload must not include inventory key %q", forbidden)
		}
	}
}

func TestDispatch_RetriesUseBackoff(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		switch n {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	raw := `{"rules":[{"name":"r1","event":"sbom.ingested","target":{"name":"hook","type":"webhook","url":"` + srv.URL + `"}}]}`
	rs, err := Parse([]byte(raw), ParseOptions{AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var sleeps []time.Duration
	d := NewDispatcher(func() *RuleSet { return rs }, DispatcherOptions{
		MaxRetries:     3,
		InitialBackoff: 100 * time.Millisecond,
		MaxBackoff:     5 * time.Second,
		Sleep: func(_ context.Context, dur time.Duration) error {
			sleeps = append(sleeps, dur)
			return nil
		},
		Logger: func(string, ...any) {},
	})

	ev := EventForSBOMIngested(models.SBOM{
		SBOMID:       uuid.New(),
		DocumentName: "app-v1",
		Project:      "app",
	}, 42, 2)

	res := d.Dispatch(context.Background(), []Event{ev})
	if res.Delivered != 1 || res.Failed != 0 {
		t.Fatalf("Dispatch = %+v, want Delivered=1 Failed=0", res)
	}
	if attempts.Load() != 3 {
		t.Fatalf("attempts = %d, want 3", attempts.Load())
	}
	if len(sleeps) != 2 || sleeps[0] != 100*time.Millisecond || sleeps[1] != 2*time.Second {
		t.Fatalf("backoff sleeps = %v, want [100ms, 2s]", sleeps)
	}
}

func TestDispatch_NoRetryOnPermanent4xx(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	raw := `{"rules":[{"name":"r1","event":"sbom.ingested","target":{"name":"hook","type":"webhook","url":"` + srv.URL + `"}}]}`
	rs, err := Parse([]byte(raw), ParseOptions{AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(func() *RuleSet { return rs }, DispatcherOptions{
		MaxRetries: 3,
		Sleep:      func(context.Context, time.Duration) error { return nil },
		Logger:     func(string, ...any) {},
	})

	res := d.Dispatch(context.Background(), []Event{EventForSBOMIngested(models.SBOM{SBOMID: uuid.New()}, 0, 0)})
	if res.Failed != 1 || attempts.Load() != 1 {
		t.Fatalf("permanent 400 should not retry: res=%+v attempts=%d", res, attempts.Load())
	}
}

func TestDispatch_DryRun(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	raw := `{"dry_run":true,"rules":[{"name":"dry","event":"policy.violation","target":{"name":"slack","type":"slack","url":"` + srv.URL + `"}}]}`
	rs, err := Parse([]byte(raw), ParseOptions{AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}

	var logs []string
	d := NewDispatcher(func() *RuleSet { return rs }, DispatcherOptions{
		Logger: func(format string, args ...any) {
			logs = append(logs, format)
		},
	})

	ev := EventForLicenseViolation(models.LicenseCompliance{
		SBOMID:               uuid.New(),
		Project:              "checkout",
		LicenseID:            "AGPL-3.0-only",
		Category:             "copyleft",
		NonCompliantPackages: []string{"pkg-a", "pkg-b"},
	}, "ci")

	res := d.Dispatch(context.Background(), []Event{ev})
	if res.DryRun != 1 || res.Delivered != 0 || hits.Load() != 0 {
		t.Fatalf("dry-run should send 0 requests: res=%+v hits=%d", res, hits.Load())
	}
	if len(logs) == 0 || !strings.Contains(logs[0], "dry-run") {
		t.Fatalf("expected dry-run log line, got %v", logs)
	}
}

func TestBuildPayload_SlackAndTeams(t *testing.T) {
	ev := EventsForVulnerability(models.Vulnerability{
		SBOMID:       uuid.New(),
		VulnID:       "GHSA-1234",
		Aliases:      []string{"CVE-2026-0001"},
		Severity:     "CRITICAL",
		PURL:         "pkg:npm/foo@1.0.0",
		FixedVersion: "1.0.1",
		Summary:      "XSS via <script> & injection",
		Project:      "storefront",
		Cluster:      "prod",
	}, "ci", false)[0]

	slackBytes, err := BuildPayload("crit", ev, TargetSlack)
	if err != nil {
		t.Fatalf("BuildPayload slack: %v", err)
	}
	var slackDoc struct {
		Blocks []struct {
			Fields []struct {
				Text string `json:"text"`
			} `json:"fields"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(slackBytes, &slackDoc); err != nil {
		t.Fatalf("unmarshal slack payload: %v", err)
	}
	foundEscaped := false
	for _, b := range slackDoc.Blocks {
		for _, f := range b.Fields {
			if strings.Contains(f.Text, "&lt;script&gt; &amp; injection") {
				foundEscaped = true
			}
		}
	}
	if !foundEscaped {
		t.Errorf("slack payload did not escape mrkdwn: %s", slackBytes)
	}

	teamsBytes, err := BuildPayload("crit", ev, TargetTeams)
	if err != nil {
		t.Fatalf("BuildPayload teams: %v", err)
	}
	if !strings.Contains(string(teamsBytes), "AdaptiveCard") || !strings.Contains(string(teamsBytes), "CVE-2026-0001") {
		t.Errorf("unexpected teams payload: %s", teamsBytes)
	}
}

func TestWatch_MissingFileAndReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notification-rules.json")

	w, err := Watch(rulesource.Options{Paths: []string{path}}, ParseOptions{ForceDryRun: true})
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	if _, err := w.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh missing file should succeed with empty ruleset: %v", err)
	}
	if got := w.Current().Value; got != nil && len(got.Rules) != 0 {
		t.Fatalf("expected 0 rules, got %d", len(got.Rules))
	}

	if err := os.WriteFile(path, []byte(`{"rules":[{"name":"r1","event":"sbom.ingested","target":{"type":"slack","url_env":"MISSING_IN_DRY_RUN"}}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh after write: %v", err)
	}
	if got := w.Current().Value; len(got.Rules) != 1 {
		t.Fatalf("expected 1 rule after reload, got %d", len(got.Rules))
	}
}

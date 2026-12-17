package enrichmentprobe

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestValidateURL_SecurityBoundaries(t *testing.T) {
	t.Parallel()

	prodCfg := DefaultGuardConfig()
	cases := []struct {
		name    string
		rawURL  string
		cfg     GuardConfig
		wantErr error
	}{
		{
			name:   "valid https public URL",
			rawURL: "https://api.deps.dev/v3/systems/npm/packages/lodash",
			cfg:    prodCfg,
		},
		{
			name:    "reject file scheme",
			rawURL:  "file:///etc/passwd",
			cfg:     prodCfg,
			wantErr: ErrInvalidScheme,
		},
		{
			name:    "reject ftp scheme",
			rawURL:  "ftp://example.com/archive.tar.gz",
			cfg:     prodCfg,
			wantErr: ErrInvalidScheme,
		},
		{
			name:    "reject plain http by default",
			rawURL:  "http://api.deps.dev/v3/systems/npm/packages/lodash",
			cfg:     prodCfg,
			wantErr: ErrInvalidScheme,
		},
		{
			name:    "reject embedded userinfo credentials",
			rawURL:  "https://user:secret@api.deps.dev/v3/systems/npm/packages/lodash",
			cfg:     prodCfg,
			wantErr: ErrBlockedHost,
		},
		{
			name:    "reject loopback ipv4",
			rawURL:  "https://127.0.0.1/secret",
			cfg:     prodCfg,
			wantErr: ErrBlockedIP,
		},
		{
			name:    "reject link-local cloud metadata ip",
			rawURL:  "https://169.254.169.254/latest/meta-data/",
			cfg:     prodCfg,
			wantErr: ErrBlockedIP,
		},
		{
			name:    "reject localhost hostname",
			rawURL:  "https://localhost:8080/internal",
			cfg:     prodCfg,
			wantErr: ErrBlockedIP,
		},
		{
			name:    "reject ipv6 loopback",
			rawURL:  "https://[::1]:8443/metrics",
			cfg:     prodCfg,
			wantErr: ErrBlockedIP,
		},
		{
			name:    "reject private rfc1918 ip",
			rawURL:  "https://10.20.30.40/clickhouse",
			cfg:     prodCfg,
			wantErr: ErrBlockedIP,
		},
		{
			name:    "reject untrusted nuget catalog host outside allowlist",
			rawURL:  "https://evil.example.org/catalog/pkg.json",
			cfg:     GuardConfig{AllowedHosts: []string{"api.nuget.org"}},
			wantErr: ErrBlockedHost,
		},
		{
			name:   "allow host inside allowlist case-insensitively",
			rawURL: "https://API.NuGet.Org/v3/catalog0/index.json",
			cfg:    GuardConfig{AllowedHosts: []string{"api.nuget.org"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ValidateURL(tc.rawURL, tc.cfg)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("expected nil error, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error matching %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestIsPublicRoutableIP(t *testing.T) {
	t.Parallel()

	cases := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"2606:4700:4700::1111", true},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"172.16.5.4", false},
		{"192.168.1.10", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"0.0.0.0", false},
		{"::1", false},
		{"fe80::1", false},
		{"::ffff:127.0.0.1", false},
		{"::ffff:169.254.169.254", false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := IsPublicRoutableIP(addr); got != tc.want {
			t.Errorf("IsPublicRoutableIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestHardenedClient_BlocksLoopbackDialAndUnsafeRedirects(t *testing.T) {
	t.Parallel()

	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"secret":"should-not-be-reached"}`))
	}))
	defer localSrv.Close()

	// Production config must block dialing loopback at net.Dialer.Control even if
	// AllowInsecureHTTPForTesting is disabled or enabled.
	prodClient := NewHardenedClient(GuardConfig{
		AllowedSchemes:   []string{"http", "https"},
		MaxResponseBytes: 1024,
	})
	resp, err := prodClient.Get(localSrv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("expected production hardened client to block loopback dial")
	}
	if !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP, got %v", err)
	}

	// Test redirect blocking: HTTPS server redirecting to HTTP downgrade.
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, localSrv.URL+"/downgrade", http.StatusFound)
	}))
	defer httpsSrv.Close()

	testCfg := GuardConfig{
		AllowedSchemes:              []string{"https", "http"},
		AllowPrivateIPsForTesting:   true,
		AllowInsecureHTTPForTesting: true,
		MaxRedirects:                3,
	}
	downgradeClient := NewHardenedClient(testCfg)
	// Reuse httptest TLS transport roots while keeping our CheckRedirect policy.
	baseTransport := httpsSrv.Client().Transport.(*http.Transport).Clone()
	downgradeClient.Transport = baseTransport

	resp, err = downgradeClient.Get(httpsSrv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("expected https->http redirect downgrade to be rejected")
	}
	if !errors.Is(err, ErrInvalidScheme) {
		t.Fatalf("expected ErrInvalidScheme on downgrade redirect, got %v", err)
	}
}

func TestHardenedClient_CrossOriginStripsAuthAndEnforcesRedirectLimit(t *testing.T) {
	t.Parallel()

	var receivedAuth string
	var receivedReferer string
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		receivedReferer = r.Header.Get("Referer")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer dest.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL+"/final", http.StatusFound)
	}))
	defer redirector.Close()

	client := NewHardenedClient(GuardConfig{
		AllowedSchemes:              []string{"http"},
		AllowPrivateIPsForTesting:   true,
		AllowInsecureHTTPForTesting: true,
		MaxRedirects:                3,
	})

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, redirector.URL+"/start", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer top-secret-token")
	req.Header.Set("Referer", "https://internal.bomhort.local/admin")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	resp.Body.Close()

	if receivedAuth != "" || receivedReferer != "" {
		t.Fatalf("expected cross-origin redirect to strip auth/referer, got auth=%q referer=%q", receivedAuth, receivedReferer)
	}

	// Verify MaxRedirects limit triggers ErrRedirectLimit.
	loopSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	defer loopSrv.Close()

	resp, err = client.Get(loopSrv.URL + "/loop")
	if err == nil {
		resp.Body.Close()
		t.Fatal("expected redirect loop to fail")
	}
	if !errors.Is(err, ErrRedirectLimit) {
		t.Fatalf("expected ErrRedirectLimit, got %v", err)
	}
}

func TestReadBoundedJSON_EnforcesExactLimit(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":"` + strings.Repeat("a", 256) + `"}`))
	}))
	defer srv.Close()

	client := NewHardenedClient(GuardConfig{
		AllowedSchemes:              []string{"http"},
		AllowPrivateIPsForTesting:   true,
		AllowInsecureHTTPForTesting: true,
	})

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var dst map[string]any
	err = ReadBoundedJSON(resp, 100, &dst)
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}
}

func TestParseRetryAfterAndSanitizeRemoteText(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	if d, ok := ParseRetryAfter("45", now); !ok || d != 45*time.Second {
		t.Fatalf("ParseRetryAfter seconds = (%v, %v), want (45s, true)", d, ok)
	}
	httpDate := now.Add(2 * time.Minute).Format(http.TimeFormat)
	if d, ok := ParseRetryAfter(httpDate, now); !ok || d != 2*time.Minute {
		t.Fatalf("ParseRetryAfter date = (%v, %v), want (2m, true)", d, ok)
	}
	if _, ok := ParseRetryAfter("0", now); ok {
		t.Fatal("expected non-positive Retry-After to return false")
	}

	dirty := "MIT\x1b[31m\x00 \u202eEvilCorp\u202c\nInc"
	clean := SanitizeRemoteText(dirty, 32)
	if strings.ContainsAny(clean, "\x1b\x00\n\u202e\u202c") {
		t.Fatalf("expected control/bidi runes stripped, got %q", clean)
	}
	if clean != "MIT[31m EvilCorpInc" {
		t.Fatalf("unexpected sanitized output %q", clean)
	}
}

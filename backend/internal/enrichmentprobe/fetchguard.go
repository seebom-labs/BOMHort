// Package enrichmentprobe prototypes a security-hardened external enrichment
// fetch guard, anti-poisoning TTL cache, and multi-signal Dependency
// Intelligence probe (outdated version distance #509, EOL #510, checksum
// integrity #516, and publication/provenance #529) for BOMHort.
package enrichmentprobe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	json "github.com/goccy/go-json"
)

const (
	// DefaultMaxResponseBytes bounds upstream JSON payloads at 10 MiB.
	DefaultMaxResponseBytes int64 = 10 << 20
	// DefaultMaxRedirects caps HTTP redirect hops per enrichment request.
	DefaultMaxRedirects = 5
	// DefaultRequestTimeout sets the per-request HTTP timeout.
	DefaultRequestTimeout = 15 * time.Second
)

var (
	// ErrInvalidScheme reports a non-allowlisted URL scheme (e.g. file://, ftp://, http://).
	ErrInvalidScheme = errors.New("enrichmentprobe: disallowed URL scheme")
	// ErrBlockedHost reports a URL targeting a disallowed host or userinfo.
	ErrBlockedHost = errors.New("enrichmentprobe: blocked host or credentials in URL")
	// ErrBlockedIP reports an outbound connection blocked by SSRF IP validation.
	ErrBlockedIP = errors.New("enrichmentprobe: blocked non-public target IP")
	// ErrRedirectLimit reports exceeding MaxRedirects.
	ErrRedirectLimit = errors.New("enrichmentprobe: too many redirects")
	// ErrResponseTooLarge reports an HTTP body exceeding MaxResponseBytes.
	ErrResponseTooLarge = errors.New("enrichmentprobe: response body exceeded byte limit")
)

// GuardConfig configures outbound fetch validation and resource limits.
type GuardConfig struct {
	AllowedSchemes              []string
	AllowedHosts                []string
	MaxResponseBytes            int64
	MaxRedirects                int
	RequestTimeout              time.Duration
	AllowPrivateIPsForTesting   bool
	AllowInsecureHTTPForTesting bool
}

// DefaultGuardConfig returns strict production defaults: HTTPS-only, public IPs
// only, 10 MiB body limit, 5 redirects max, and 15 s request timeout.
func DefaultGuardConfig() GuardConfig {
	return GuardConfig{
		AllowedSchemes:   []string{"https"},
		MaxResponseBytes: DefaultMaxResponseBytes,
		MaxRedirects:     DefaultMaxRedirects,
		RequestTimeout:   DefaultRequestTimeout,
	}
}

func (c GuardConfig) normalized() GuardConfig {
	if len(c.AllowedSchemes) == 0 {
		if c.AllowInsecureHTTPForTesting {
			c.AllowedSchemes = []string{"https", "http"}
		} else {
			c.AllowedSchemes = []string{"https"}
		}
	}
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if c.MaxRedirects <= 0 {
		c.MaxRedirects = DefaultMaxRedirects
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = DefaultRequestTimeout
	}
	return c
}

// ValidateURL verifies scheme, host, absence of embedded credentials, and
// optional host allowlists before any HTTP request is issued.
func ValidateURL(rawURL string, cfg GuardConfig) (*url.URL, error) {
	cfg = cfg.normalized()
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("enrichmentprobe: invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if !containsFold(cfg.AllowedSchemes, scheme) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidScheme, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded userinfo rejected", ErrBlockedHost)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: missing hostname", ErrBlockedHost)
	}
	if !cfg.AllowPrivateIPsForTesting {
		if ip, err := netip.ParseAddr(host); err == nil && !IsPublicRoutableIP(ip) {
			return nil, fmt.Errorf("%w: %s", ErrBlockedIP, ip)
		}
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") {
			return nil, fmt.Errorf("%w: internal hostname %q", ErrBlockedIP, host)
		}
	}
	if len(cfg.AllowedHosts) > 0 && !containsFold(cfg.AllowedHosts, host) {
		return nil, fmt.Errorf("%w: host %q outside allowlist", ErrBlockedHost, host)
	}
	return u, nil
}

// IsPublicRoutableIP reports whether ip is a globally routable unicast address,
// rejecting loopback, RFC1918 private, link-local (metadata), multicast, and
// unspecified addresses (including IPv4-mapped IPv6 forms).
func IsPublicRoutableIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	// Explicitly guard CGNAT (100.64.0.0/10) and benchmarking/reserved space.
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return false
		}
		if b[0] == 0 || b[0] >= 240 {
			return false
		}
	}
	return ip.IsGlobalUnicast()
}

// NewHardenedClient constructs an *http.Client that enforces GuardConfig across
// initial requests, post-DNS TCP dials (via net.Dialer.Control), and redirects.
func NewHardenedClient(cfg GuardConfig) *http.Client {
	cfg = cfg.normalized()

	dialer := &net.Dialer{
		Timeout:   cfg.RequestTimeout,
		KeepAlive: 30 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			if cfg.AllowPrivateIPsForTesting {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid address %q", ErrBlockedIP, address)
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || !IsPublicRoutableIP(ip) {
				return fmt.Errorf("%w: %s", ErrBlockedIP, host)
			}
			return nil
		},
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: cfg.RequestTimeout,
	}

	return &http.Client{
		Timeout:   cfg.RequestTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= cfg.MaxRedirects {
				return fmt.Errorf("%w: max %d hops", ErrRedirectLimit, cfg.MaxRedirects)
			}
			if _, err := ValidateURL(req.URL.String(), cfg); err != nil {
				return err
			}
			if len(via) > 0 {
				prev := via[len(via)-1].URL
				// Block HTTPS -> HTTP downgrades regardless of test flags.
				if strings.EqualFold(prev.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
					return fmt.Errorf("%w: downgrade from https to %s", ErrInvalidScheme, req.URL.Scheme)
				}
				if !sameOrigin(prev, req.URL) {
					req.Header.Del("Authorization")
					req.Header.Del("Proxy-Authorization")
					req.Header.Del("Cookie")
					req.Header.Del("Referer")
					req.URL.User = nil
				}
			}
			return nil
		},
	}
}

// ReadBoundedJSON reads up to maxBytes+1 from resp.Body so oversized payloads
// fail explicitly with ErrResponseTooLarge instead of silent JSON truncation.
func ReadBoundedJSON(resp *http.Response, maxBytes int64, dst any) error {
	if resp == nil || resp.Body == nil {
		return errors.New("enrichmentprobe: empty response body")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > maxBytes {
		return fmt.Errorf("%w: limit %d bytes", ErrResponseTooLarge, maxBytes)
	}
	if dst == nil {
		return nil
	}
	return json.Unmarshal(data, dst)
}

// ParseRetryAfter parses an HTTP Retry-After header (seconds or HTTP-date) and
// returns a positive delay without blocking the caller.
func ParseRetryAfter(header string, now time.Time) (time.Duration, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(header); err == nil {
		if secs <= 0 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(header); err == nil {
		d := t.Sub(now)
		if d <= 0 {
			return 0, false
		}
		return d, true
	}
	return 0, false
}

// SanitizeRemoteText strips control characters, ANSI escape prefixes, and
// bidirectional Unicode overrides from untrusted registry/notice strings and
// bounds output length to maxRunes (0 = unbounded).
func SanitizeRemoteText(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := 0
	for _, r := range s {
		if unicode.IsControl(r) || isBidiOrZeroWidth(r) {
			continue
		}
		if maxRunes > 0 && runes >= maxRunes {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
		runes++
	}
	return strings.TrimSpace(b.String())
}

func isBidiOrZeroWidth(r rune) bool {
	return (r >= 0x200B && r <= 0x200F) ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0xFEFF
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return ""
}

func containsFold(items []string, target string) bool {
	for _, item := range items {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

// Ensure Context errors stay distinguishable when callers pass canceled contexts.
func isContextErr(ctx context.Context, err error) bool {
	return ctx != nil && (ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded))
}

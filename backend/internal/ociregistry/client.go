// Package ociregistry fetches in-toto SBOM attestations from OCI registries
// via the Distribution v2 referrers API and cosign .att fallback.
package ociregistry

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/goccy/go-json"
)

const (
	maxManifestBytes = 16 << 20
	maxLayerBytes    = 64 << 20

	PredicateSPDX      = "https://spdx.dev/Document"
	PredicateCycloneDX = "https://cyclonedx.org/bom"
)

// Attestation holds a fetched SBOM attestation envelope and its metadata.
type Attestation struct {
	ImageRef      string
	Digest        string
	EnvelopeBytes []byte
	PredicateType string
	BuilderID     string
}

// Client talks to OCI Distribution v2 registries over HTTP.
type Client struct {
	httpClient    *http.Client
	allowInsecure bool
}

// NewClient creates an OCI registry client that enforces HTTPS and blocks private/loopback addresses.
func NewClient(httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	c := &Client{httpClient: httpClient}
	origRedirect := httpClient.CheckRedirect
	cp := *httpClient
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := validateRemoteURL(req.URL.String(), c.allowInsecure); err != nil {
			return err
		}
		if origRedirect != nil {
			return origRedirect(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	c.httpClient = &cp
	return c
}

// NewTestClient creates an OCI registry client for tests that allows plain HTTP and loopback hosts.
func NewTestClient(httpClient *http.Client) *Client {
	c := NewClient(httpClient)
	c.allowInsecure = true
	return c
}

func validateRemoteURL(rawURL string, allowInsecure bool) error {
	if allowInsecure {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("plain %q scheme is not allowed; https required", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("empty host")
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
		return fmt.Errorf("host %q is not allowed", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return fmt.Errorf("private or loopback IP %q is not allowed", host)
		}
		return nil
	}
	ips, err := net.LookupIP(host)
	if err == nil {
		for _, ip := range ips {
			if isBlockedIP(ip) {
				return fmt.Errorf("host %q resolves to blocked IP", host)
			}
		}
	}
	return nil
}

func isBlockedIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// ParseRef splits an OCI image reference into scheme, registry host, repository, and tag/digest reference.
func ParseRef(raw string) (scheme, registry, repo, reference string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", "", errors.New("empty image reference")
	}

	if strings.HasPrefix(raw, "http://") {
		scheme = "http"
		raw = strings.TrimPrefix(raw, "http://")
	} else if strings.HasPrefix(raw, "https://") {
		scheme = "https"
		raw = strings.TrimPrefix(raw, "https://")
	}

	var digest string
	if idx := strings.Index(raw, "@"); idx >= 0 {
		digest = raw[idx+1:]
		raw = raw[:idx]
	}

	var tag string
	lastSlash := strings.LastIndex(raw, "/")
	if lastColon := strings.LastIndex(raw, ":"); lastColon > lastSlash {
		tag = raw[lastColon+1:]
		raw = raw[:lastColon]
	}

	parts := strings.SplitN(raw, "/", 2)
	if len(parts) == 1 || (!strings.Contains(parts[0], ".") && !strings.Contains(parts[0], ":") && parts[0] != "localhost") {
		registry = "registry-1.docker.io"
		if len(parts) == 1 {
			repo = "library/" + raw
		} else {
			repo = raw
		}
	} else {
		registry = parts[0]
		if registry == "docker.io" {
			registry = "registry-1.docker.io"
		}
		repo = parts[1]
	}

	if repo == "" {
		return "", "", "", "", fmt.Errorf("missing repository in %q", raw)
	}

	if scheme == "" {
		if strings.HasPrefix(registry, "localhost") || strings.HasPrefix(registry, "127.0.0.1") {
			scheme = "http"
		} else {
			scheme = "https"
		}
	}

	reference = digest
	if reference == "" {
		reference = tag
	}
	if reference == "" {
		reference = "latest"
	}
	return scheme, registry, repo, reference, nil
}

type ociIndex struct {
	Manifests []struct {
		MediaType    string            `json:"mediaType"`
		Digest       string            `json:"digest"`
		ArtifactType string            `json:"artifactType"`
		Annotations  map[string]string `json:"annotations"`
	} `json:"manifests"`
}

type ociManifest struct {
	Config struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
	} `json:"config"`
	Layers []struct {
		MediaType   string            `json:"mediaType"`
		Digest      string            `json:"digest"`
		Annotations map[string]string `json:"annotations"`
	} `json:"layers"`
}

// FetchSBOMAttestation resolves the image digest and fetches an attached SPDX
// or CycloneDX in-toto attestation (SPDX preferred).
func (c *Client) FetchSBOMAttestation(ctx context.Context, rawRef string) (*Attestation, error) {
	scheme, registry, repo, ref, err := ParseRef(rawRef)
	if err != nil {
		return nil, err
	}
	base := scheme + "://" + registry
	if err := validateRemoteURL(base, c.allowInsecure); err != nil {
		return nil, fmt.Errorf("registry URL rejected: %w", err)
	}

	digest := ref
	if !strings.HasPrefix(ref, "sha256:") {
		resolved, err := c.resolveDigest(ctx, base, repo, ref)
		if err != nil {
			return nil, fmt.Errorf("resolve digest for %s: %w", rawRef, err)
		}
		digest = resolved
	}

	var candidates [][]byte
	// 1. OCI 1.1 Referrers API
	if idxBytes, err := c.get(ctx, fmt.Sprintf("%s/v2/%s/referrers/%s", base, repo, digest), "application/vnd.oci.image.index.v1+json"); err == nil {
		var idx ociIndex
		if json.Unmarshal(idxBytes, &idx) == nil {
			for _, m := range idx.Manifests {
				layers, err := c.fetchManifestLayers(ctx, base, repo, m.Digest)
				if err == nil {
					candidates = append(candidates, layers...)
				}
			}
		}
	}

	best, slsaBuilder := selectAttestation(rawRef, digest, candidates)

	// 2. Cosign .att tag fallback (sha256-<hex>.att) whenever no SBOM was found among referrers.
	if best == nil {
		attTag := strings.Replace(digest, ":", "-", 1) + ".att"
		if layers, err := c.fetchManifestLayers(ctx, base, repo, attTag); err == nil {
			best, slsaBuilder = selectAttestation(rawRef, digest, layers)
		}
	}

	if best == nil {
		return nil, fmt.Errorf("no SPDX or CycloneDX attestation found for %s (%s)", rawRef, digest)
	}
	best.BuilderID = slsaBuilder
	return best, nil
}

func (c *Client) resolveDigest(ctx context.Context, base, repo, ref string) (string, error) {
	u := fmt.Sprintf("%s/v2/%s/manifests/%s", base, repo, ref)
	accept := strings.Join([]string{
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	}, ", ")
	resp, body, err := c.doWithAuth(ctx, http.MethodGet, u, accept, maxManifestBytes)
	if err != nil {
		return "", err
	}
	if d := strings.TrimSpace(resp.Header.Get("Docker-Content-Digest")); strings.HasPrefix(d, "sha256:") {
		return d, nil
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (c *Client) fetchManifestLayers(ctx context.Context, base, repo, ref string) ([][]byte, error) {
	accept := "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
	manifestBytes, err := c.get(ctx, fmt.Sprintf("%s/v2/%s/manifests/%s", base, repo, ref), accept)
	if err != nil {
		return nil, err
	}
	var m ociManifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return nil, err
	}
	var out [][]byte
	for _, l := range m.Layers {
		if l.Digest == "" {
			continue
		}
		blob, err := c.get(ctx, fmt.Sprintf("%s/v2/%s/blobs/%s", base, repo, l.Digest), "*/*")
		if err != nil {
			continue
		}
		if strings.HasPrefix(l.Digest, "sha256:") {
			sum := sha256.Sum256(blob)
			if "sha256:"+hex.EncodeToString(sum[:]) != l.Digest {
				continue
			}
		}
		out = append(out, blob)
	}
	return out, nil
}

func (c *Client) get(ctx context.Context, rawURL, accept string) ([]byte, error) {
	_, body, err := c.doWithAuth(ctx, http.MethodGet, rawURL, accept, maxLayerBytes)
	return body, err
}

func (c *Client) doWithAuth(ctx context.Context, method, rawURL, accept string, limit int64) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		challenge := resp.Header.Get("WWW-Authenticate")
		resp.Body.Close()
		token, err := c.fetchBearerToken(ctx, challenge)
		if err != nil {
			return nil, nil, err
		}
		req2, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
		if err != nil {
			return nil, nil, err
		}
		if accept != "" {
			req2.Header.Set("Accept", accept)
		}
		req2.Header.Set("Authorization", "Bearer "+token)
		resp, err = c.httpClient.Do(req2)
		if err != nil {
			return nil, nil, err
		}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	return resp, body, nil
}

func (c *Client) fetchBearerToken(ctx context.Context, header string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return "", fmt.Errorf("unsupported auth challenge: %q", header)
	}
	params := parseAuthParams(header[len("Bearer "):])
	realm := params["realm"]
	if realm == "" {
		return "", errors.New("bearer challenge missing realm")
	}
	u, err := url.Parse(realm)
	if err != nil {
		return "", err
	}
	if err := validateRemoteURL(u.String(), c.allowInsecure); err != nil {
		return "", fmt.Errorf("token realm rejected: %w", err)
	}
	q := u.Query()
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	if params["scope"] != "" {
		q.Set("scope", params["scope"])
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return "", err
	}
	if tok.Token != "" {
		return tok.Token, nil
	}
	return tok.AccessToken, nil
}

func parseAuthParams(s string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(s, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.Trim(strings.TrimSpace(kv[1]), `"`)
	}
	return out
}

type dsseEnvelope struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

// UnwrapDSSE decodes a DSSE envelope if raw is one, returning the inner in-toto
// payload bytes and predicateType. If raw is not DSSE, raw is returned as-is.
func UnwrapDSSE(raw []byte) (payload []byte, predicateType string, hasSignature bool, isDSSE bool) {
	var env dsseEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Payload == "" || env.PayloadType == "" {
		var stmt struct {
			PredicateType string `json:"predicateType"`
		}
		_ = json.Unmarshal(raw, &stmt)
		return raw, stmt.PredicateType, false, false
	}
	decoded, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return raw, "", false, false
	}
	var stmt struct {
		PredicateType string `json:"predicateType"`
	}
	_ = json.Unmarshal(decoded, &stmt)
	return decoded, stmt.PredicateType, len(env.Signatures) > 0, true
}

// VerifyDSSE verifies a DSSE envelope signature against a PEM-encoded public key
// and checks that expectedDigest (if non-empty) matches a subject sha256 digest in the statement.
func VerifyDSSE(raw []byte, pubKeyPEM []byte, expectedDigest string) bool {
	if len(pubKeyPEM) == 0 {
		return false
	}
	var env dsseEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Payload == "" || len(env.Signatures) == 0 {
		return false
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return false
	}
	if expectedDigest != "" && !statementMatchesDigest(payload, expectedDigest) {
		return false
	}
	block, _ := pem.Decode(pubKeyPEM)
	if block == nil {
		return false
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return false
	}

	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(env.PayloadType), env.PayloadType, len(payload)))
	pae = append(pae, payload...)
	digest := sha256.Sum256(pae)

	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		switch k := pub.(type) {
		case *ecdsa.PublicKey:
			if ecdsa.VerifyASN1(k, digest[:], sig) {
				return true
			}
		case ed25519.PublicKey:
			if ed25519.Verify(k, pae, sig) {
				return true
			}
		case *rsa.PublicKey:
			if rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) == nil {
				return true
			}
		}
	}
	return false
}

func extractSLSABuilder(payload []byte) string {
	var slsa struct {
		Predicate struct {
			Builder struct {
				ID string `json:"id"`
			} `json:"builder"`
			RunDetails struct {
				Builder struct {
					ID string `json:"id"`
				} `json:"builder"`
			} `json:"runDetails"`
		} `json:"predicate"`
	}
	if json.Unmarshal(payload, &slsa) != nil {
		return ""
	}
	if slsa.Predicate.RunDetails.Builder.ID != "" {
		return slsa.Predicate.RunDetails.Builder.ID
	}
	return slsa.Predicate.Builder.ID
}

func selectAttestation(rawRef, digest string, candidates [][]byte) (*Attestation, string) {
	var best *Attestation
	var slsaBuilder string
	for _, layer := range candidates {
		payload, predType, _, _ := UnwrapDSSE(layer)
		if predType == "" {
			var probe struct {
				PredicateType string `json:"predicateType"`
			}
			_ = json.Unmarshal(payload, &probe)
			predType = probe.PredicateType
		}
		if strings.HasPrefix(predType, "https://slsa.dev/provenance") {
			if b := extractSLSABuilder(payload); b != "" {
				slsaBuilder = b
			}
			continue
		}
		isSPDX := strings.HasPrefix(predType, PredicateSPDX)
		isCDX := strings.HasPrefix(predType, PredicateCycloneDX)
		if !isSPDX && !isCDX {
			continue
		}
		if best == nil || (isSPDX && !strings.HasPrefix(best.PredicateType, PredicateSPDX)) {
			best = &Attestation{
				ImageRef:      rawRef,
				Digest:        digest,
				EnvelopeBytes: layer,
				PredicateType: predType,
			}
		}
	}
	return best, slsaBuilder
}

func statementMatchesDigest(payload []byte, expectedDigest string) bool {
	want := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(expectedDigest)), "sha256:")
	if want == "" {
		return false
	}
	var stmt struct {
		Subject []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if json.Unmarshal(payload, &stmt) != nil {
		return false
	}
	for _, s := range stmt.Subject {
		if strings.EqualFold(s.Digest["sha256"], want) {
			return true
		}
	}
	return false
}

// ExtractPredicate returns the raw JSON of the in-toto statement's `predicate` field,
// or the original payload if it is not an in-toto statement.
func ExtractPredicate(payload []byte) []byte {
	var stmt struct {
		PredicateType string          `json:"predicateType"`
		Predicate     json.RawMessage `json:"predicate"`
	}
	if json.Unmarshal(payload, &stmt) == nil && stmt.PredicateType != "" && len(stmt.Predicate) > 0 {
		return stmt.Predicate
	}
	return payload
}

package ociregistry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseRef(t *testing.T) {
	cases := []struct {
		raw      string
		scheme   string
		registry string
		repo     string
		ref      string
	}{
		{"alpine:3.20", "https", "registry-1.docker.io", "library/alpine", "3.20"},
		{"ghcr.io/org/app:v1", "https", "ghcr.io", "org/app", "v1"},
		{"ghcr.io/org/app@sha256:abc", "https", "ghcr.io", "org/app", "sha256:abc"},
		{"localhost:5000/test/img:latest", "http", "localhost:5000", "test/img", "latest"},
	}
	for _, tc := range cases {
		s, r, repo, ref, err := ParseRef(tc.raw)
		if err != nil {
			t.Fatalf("ParseRef(%q) error = %v", tc.raw, err)
		}
		if s != tc.scheme || r != tc.registry || repo != tc.repo || ref != tc.ref {
			t.Errorf("ParseRef(%q) = (%q, %q, %q, %q), want (%q, %q, %q, %q)", tc.raw, s, r, repo, ref, tc.scheme, tc.registry, tc.repo, tc.ref)
		}
	}
}

func TestFetchSBOMAttestationReferrersAndDSSEVerify(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	spdxStmt := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"org/app","digest":{"sha256":%q}}],"predicateType":"https://spdx.dev/Document","predicate":{"spdxVersion":"SPDX-2.3","name":"demo"}}`, strings.Repeat("a", 64))
	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len("application/vnd.in-toto+json"), "application/vnd.in-toto+json", len(spdxStmt), spdxStmt))
	sum := sha256.Sum256(pae)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	dsse := fmt.Sprintf(`{"payloadType":"application/vnd.in-toto+json","payload":%q,"signatures":[{"keyid":"k1","sig":%q}]}`,
		base64.StdEncoding.EncodeToString([]byte(spdxStmt)), base64.StdEncoding.EncodeToString(sig))

	slsaStmt := `{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","predicate":{"runDetails":{"builder":{"id":"https://github.com/actions/runner"}}}}`

	imgDigest := "sha256:" + strings.Repeat("a", 64)
	spdxDigest := digestOf(dsse)
	slsaDigest := digestOf(slsaStmt)
	attManifest1 := fmt.Sprintf(`{"layers":[{"mediaType":"application/vnd.dsse.envelope.v1+json","digest":%q}]}`, spdxDigest)
	attManifest2 := fmt.Sprintf(`{"layers":[{"mediaType":"application/vnd.in-toto+json","digest":%q}]}`, slsaDigest)
	m1Digest := digestOf(attManifest1)
	m2Digest := digestOf(attManifest2)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok-123"})
		case "/v2/org/app/manifests/v1":
			if r.Header.Get("Authorization") != "Bearer tok-123" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="reg",scope="repository:org/app:pull"`, srv.URL))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Docker-Content-Digest", imgDigest)
			_, _ = w.Write([]byte(`{}`))
		case "/v2/org/app/referrers/" + imgDigest:
			_, _ = fmt.Fprintf(w, `{"manifests":[{"digest":%q},{"digest":%q}]}`, m1Digest, m2Digest)
		case "/v2/org/app/manifests/" + m1Digest:
			_, _ = w.Write([]byte(attManifest1))
		case "/v2/org/app/manifests/" + m2Digest:
			_, _ = w.Write([]byte(attManifest2))
		case "/v2/org/app/blobs/" + spdxDigest:
			_, _ = w.Write([]byte(dsse))
		case "/v2/org/app/blobs/" + slsaDigest:
			_, _ = w.Write([]byte(slsaStmt))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewTestClient(srv.Client())
	att, err := client.FetchSBOMAttestation(context.Background(), srv.URL+"/org/app:v1")
	if err != nil {
		t.Fatalf("FetchSBOMAttestation() error = %v", err)
	}
	if att.Digest != imgDigest {
		t.Errorf("Digest = %q, want %q", att.Digest, imgDigest)
	}
	if att.PredicateType != PredicateSPDX {
		t.Errorf("PredicateType = %q, want %q", att.PredicateType, PredicateSPDX)
	}
	if att.BuilderID != "https://github.com/actions/runner" {
		t.Errorf("BuilderID = %q", att.BuilderID)
	}
	if !VerifyDSSE(att.EnvelopeBytes, pubPEM, imgDigest) {
		t.Error("VerifyDSSE() = false, want true")
	}
	if VerifyDSSE(att.EnvelopeBytes, pubPEM, "sha256:"+strings.Repeat("f", 64)) {
		t.Error("VerifyDSSE() with mismatched subject digest = true, want false")
	}
	if VerifyDSSE(att.EnvelopeBytes, []byte("bad-pem"), imgDigest) {
		t.Error("VerifyDSSE() with bad PEM = true, want false")
	}
	if _, err := NewClient(srv.Client()).FetchSBOMAttestation(context.Background(), srv.URL+"/org/app:v1"); err == nil {
		t.Error("NewClient() should reject plain http / loopback URL")
	}
}

func TestFetchSBOMAttestationCosignFallback(t *testing.T) {
	cdxStmt := `{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://cyclonedx.org/bom","predicate":{"bomFormat":"CycloneDX","specVersion":"1.5"}}`
	cdxDigest := digestOf(cdxStmt)
	attManifest := fmt.Sprintf(`{"layers":[{"mediaType":"application/vnd.in-toto+json","digest":%q}]}`, cdxDigest)
	imgDigest := "sha256:" + strings.Repeat("b", 64)
	attTag := "sha256-" + strings.Repeat("b", 64) + ".att"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/app/manifests/" + attTag:
			_, _ = w.Write([]byte(attManifest))
		case "/v2/org/app/blobs/" + cdxDigest:
			_, _ = w.Write([]byte(cdxStmt))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewTestClient(srv.Client())
	att, err := client.FetchSBOMAttestation(context.Background(), srv.URL+"/org/app@"+imgDigest)
	if err != nil {
		t.Fatalf("FetchSBOMAttestation() error = %v", err)
	}
	if att.PredicateType != PredicateCycloneDX {
		t.Errorf("PredicateType = %q, want %q", att.PredicateType, PredicateCycloneDX)
	}
}

func digestOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(h[:])
}

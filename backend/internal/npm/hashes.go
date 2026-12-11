package npm

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/integrity"
)

// distManifest is the subset of the version manifest carrying its tarball hashes.
type distManifest struct {
	Dist struct {
		Integrity string `json:"integrity"`
		Shasum    string `json:"shasum"`
	} `json:"dist"`
}

// RegistryHashes returns the hashes the registry publishes for the tarball of
// the npm package version in purl, as "algo:hex" (#516). handled is false for
// other ecosystems; definite is false when the registry gave no answer
// (versionless purl, unknown version, transport error), so the package stays
// unchecked and is retried by the next SBOM. Definite answers are cached per
// version: a published version's hashes never change.
func (r *Resolver) RegistryHashes(ctx context.Context, purl string) (hashes []string, handled, definite bool) {
	name, version, ok := ExtractNPMPackage(purl)
	if !ok {
		return nil, false, false
	}
	if version == "" {
		return nil, true, false
	}
	key := CacheKey(name, version)
	if cached, found := r.hashes.Load(key); found {
		return cached.([]string), true, true
	}
	if err := r.limiter.Wait(ctx); err != nil {
		return nil, true, false
	}
	hashes, definite = r.fetchHashes(ctx, name, version)
	if definite {
		r.hashes.Store(key, hashes)
	}
	return hashes, true, definite
}

func (r *Resolver) fetchHashes(ctx context.Context, name, version string) ([]string, bool) {
	u := fmt.Sprintf("%s/%s/%s", r.baseURL, url.PathEscape(name), url.PathEscape(version))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomhort-integrity-check")
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	var m distManifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&m); err != nil {
		return nil, false
	}
	hashes := []string{}
	for _, sri := range strings.Fields(m.Dist.Integrity) {
		if h := fromSRI(sri); h != "" {
			hashes = append(hashes, h)
		}
	}
	if h := integrity.Format(integrity.Hash{Algorithm: "sha1", Value: m.Dist.Shasum}); h != "" {
		hashes = append(hashes, h)
	}
	return hashes, true
}

// fromSRI converts a Subresource Integrity value ("sha512-<base64>") to "algo:hex".
func fromSRI(sri string) string {
	algo, b64, ok := strings.Cut(sri, "-")
	if !ok {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return ""
	}
	return integrity.Format(integrity.Hash{Algorithm: algo, Value: hex.EncodeToString(raw)})
}

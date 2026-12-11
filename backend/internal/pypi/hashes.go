package pypi

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/integrity"
)

// releaseFiles is the subset of a release document listing its files' digests.
type releaseFiles struct {
	URLs []struct {
		Digests map[string]string `json:"digests"`
	} `json:"urls"`
}

// RegistryHashes returns the digests PyPI publishes for every file of the
// release in purl (wheels and sdist), sorted and deduplicated, as "algo:hex"
// (#516). An SBOM hash matching any of them verifies. handled is false for
// other ecosystems; definite is false when PyPI gave no answer (versionless
// purl, unknown release, transport error). Definite answers are cached per
// release: PyPI files are immutable once uploaded.
func (r *Resolver) RegistryHashes(ctx context.Context, purl string) (hashes []string, handled, definite bool) {
	name, version, ok := ExtractPyPIPackage(purl)
	if !ok {
		return nil, false, false
	}
	if version == "" {
		return nil, true, false
	}
	key := cacheKey(name, version)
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
	u := fmt.Sprintf("%s/%s/%s/json", r.baseURL, url.PathEscape(name), url.PathEscape(version))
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
	var doc releaseFiles
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&doc); err != nil {
		return nil, false
	}
	hashes := []string{}
	for _, file := range doc.URLs {
		for algo, value := range file.Digests {
			if h := integrity.Format(integrity.Hash{Algorithm: algo, Value: value}); h != "" {
				hashes = append(hashes, h)
			}
		}
	}
	slices.Sort(hashes)
	return slices.Compact(hashes), true
}

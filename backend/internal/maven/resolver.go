// Package maven resolves unknown Maven package licenses by reading POM files
// from Maven Central and walking <parent> links (#804).
//
// Many Maven artifacts omit <licenses> and inherit it from a parent POM several
// levels up (e.g. org.apache.commons:commons-pool2 -> commons-parent -> apache).
// deps.dev only reports what the artifact itself publishes, so this resolver
// runs after deps.dev and walks up to 10 <parent> links to find the first POM
// that declares <licenses>.
package maven

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/internal/ratelimit"
)

const (
	// DefaultBaseURL is the public Maven Central repository.
	DefaultBaseURL = "https://repo1.maven.org/maven2"

	defaultRate  = 5.0
	defaultBurst = 10

	// maxParentDepth caps <parent> traversal to bound requests and stop runaway chains.
	maxParentDepth = 10

	// maxPOMSize caps one POM document download (2 MiB).
	maxPOMSize = 2 << 20
)

// Resolver resolves Maven package licenses from Maven Central POM chains.
type Resolver struct {
	baseURL    string
	httpClient *http.Client
	limiter    *ratelimit.TokenBucket
	license.ResolverCache
}

// NewResolver creates a resolver against Maven Central.
func NewResolver() *Resolver { return NewResolverWithBaseURL(DefaultBaseURL) }

// NewResolverWithBaseURL creates a resolver against a custom repository URL
// (or an httptest server).
func NewResolverWithBaseURL(baseURL string) *Resolver {
	return &Resolver{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Timeout: 15 * time.Second},
		limiter:    ratelimit.NewTokenBucket(defaultRate, defaultBurst),
	}
}

// ExtractMavenPackage parses "pkg:maven/<group>/<artifact>@<version>".
// Versionless or placeholder-version PURLs return ok=false (deps.dev covers
// those; this resolver does not query maven-metadata.xml).
func ExtractMavenPackage(purl string) (group, artifact, version string, ok bool) {
	const prefix = "pkg:maven/"
	if !strings.HasPrefix(purl, prefix) {
		return "", "", "", false
	}
	rest := purl[len(prefix):]
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return "", "", "", false
	}
	coords, ver := rest[:at], rest[at+1:]
	slash := strings.Index(coords, "/")
	if slash <= 0 || slash == len(coords)-1 {
		return "", "", "", false
	}
	group, artifact = coords[:slash], coords[slash+1:]
	if strings.Contains(artifact, "/") {
		return "", "", "", false
	}
	if decoded, err := url.PathUnescape(group); err == nil {
		group = decoded
	}
	if decoded, err := url.PathUnescape(artifact); err == nil {
		artifact = decoded
	}
	if decoded, err := url.PathUnescape(ver); err == nil {
		ver = decoded
	}
	group = strings.TrimSpace(group)
	artifact = strings.TrimSpace(artifact)
	version = strings.TrimSpace(ver)

	if !validCoord(group) || !validCoord(artifact) {
		return "", "", "", false
	}
	switch strings.ToLower(version) {
	case "", "unknown", "noassertion", "none", "*", "latest":
		return "", "", "", false
	}
	if !license.ValidVersion(version) {
		return "", "", "", false
	}
	return group, artifact, version, true
}

func validCoord(s string) bool {
	if s == "" || s == "." || s == ".." || strings.Contains(s, "..") {
		return false
	}
	return !strings.ContainsAny(s, "/\\ \t\r\n")
}

func cacheKey(group, artifact, version string) string {
	return group + ":" + artifact + "@" + version
}

// Resolve returns the license expression of a Maven package, or "".
// Positive results, 404 not-published artifacts, and no-license-upstream chains
// are cached; transient errors, missing parents, cycles, and malformed POMs are
// not cached so a later retry can succeed.
func (r *Resolver) Resolve(ctx context.Context, purl string) string {
	group, artifact, version, ok := ExtractMavenPackage(purl)
	if !ok {
		return ""
	}
	key := cacheKey(group, artifact, version)
	if lic, _, found := r.Load(key); found {
		return lic
	}
	val, cacheable := r.resolveChain(ctx, group, artifact, version)
	if cacheable {
		r.StoreValue(key, val)
	}
	lic, _ := license.SplitCacheValue(val)
	if lic != "" {
		log.Printf("  Maven POM license resolved: %s → %s", key, lic)
	}
	return lic
}

// Explain reports why a Maven PURL stayed unresolved. handled is false for
// other ecosystems or versionless Maven PURLs.
func (r *Resolver) Explain(purl string) (handled bool, reason string, latest bool) {
	group, artifact, version, ok := ExtractMavenPackage(purl)
	if !ok {
		return false, "", false
	}
	return true, r.Reason(cacheKey(group, artifact, version)), false
}

type pomProject struct {
	GroupID    string        `xml:"groupId"`
	ArtifactID string        `xml:"artifactId"`
	Version    string        `xml:"version"`
	Parent     *pomParent    `xml:"parent"`
	Licenses   []pomLicense  `xml:"licenses>license"`
	Properties pomProperties `xml:"properties"`
}

type pomParent struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

type pomLicense struct {
	Name string `xml:"name"`
}

type pomProperties map[string]string

func (p *pomProperties) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	m := make(map[string]string)
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			var val string
			if err := d.DecodeElement(&val, &t); err != nil {
				return err
			}
			m[t.Name.Local] = strings.TrimSpace(val)
		case xml.EndElement:
			if t.Name == start.Name {
				*p = m
				return nil
			}
		}
	}
}

var errNotFound = errors.New("pom not found")

func (r *Resolver) resolveChain(ctx context.Context, group, artifact, version string) (string, bool) {
	visited := make(map[string]bool)
	props := make(map[string]string)

	curGroup, curArtifact, curVersion := group, artifact, version
	for depth := 0; depth <= maxParentDepth; depth++ {
		coordKey := cacheKey(curGroup, curArtifact, curVersion)
		if visited[coordKey] {
			return "", false
		}
		visited[coordKey] = true

		pom, err := r.fetchPOM(ctx, curGroup, curArtifact, curVersion)
		if err != nil {
			if errors.Is(err, errNotFound) && depth == 0 {
				return license.NegativeCacheValue(license.ReasonNotPublished), true
			}
			// Transient error, malformed XML, or missing parent POM: do not cache.
			return "", false
		}

		// Child properties take precedence over parent properties.
		for k, v := range pom.Properties {
			if _, exists := props[k]; !exists {
				props[k] = v
			}
		}
		localProps := buildLocalProps(props, curGroup, curArtifact, curVersion, pom)

		if expr := extractLicenses(pom.Licenses, localProps); expr != "" {
			return expr, true
		}

		if pom.Parent == nil {
			return license.NegativeCacheValue(license.ReasonNoLicenseUpstream), true
		}
		nextGroup := strings.TrimSpace(interpolate(pom.Parent.GroupID, localProps))
		nextArtifact := strings.TrimSpace(interpolate(pom.Parent.ArtifactID, localProps))
		nextVersion := strings.TrimSpace(interpolate(pom.Parent.Version, localProps))
		if !validCoord(nextGroup) || !validCoord(nextArtifact) || !license.ValidVersion(nextVersion) {
			return "", false
		}
		curGroup, curArtifact, curVersion = nextGroup, nextArtifact, nextVersion
	}

	// Exceeded maxParentDepth without finding <licenses>: do not cache.
	return "", false
}

func buildLocalProps(inherited map[string]string, group, artifact, version string, pom *pomProject) map[string]string {
	m := make(map[string]string, len(inherited)+8)
	for k, v := range inherited {
		m[k] = v
	}
	g := strings.TrimSpace(pom.GroupID)
	if g == "" {
		g = group
	}
	a := strings.TrimSpace(pom.ArtifactID)
	if a == "" {
		a = artifact
	}
	v := strings.TrimSpace(pom.Version)
	if v == "" {
		v = version
	}
	m["project.groupId"] = g
	m["pom.groupId"] = g
	m["project.artifactId"] = a
	m["pom.artifactId"] = a
	m["project.version"] = v
	m["pom.version"] = v
	if pom.Parent != nil {
		m["project.parent.groupId"] = strings.TrimSpace(pom.Parent.GroupID)
		m["project.parent.artifactId"] = strings.TrimSpace(pom.Parent.ArtifactID)
		m["project.parent.version"] = strings.TrimSpace(pom.Parent.Version)
	}
	return m
}

var propPlaceholderRe = regexp.MustCompile(`\$\{([^}]+)\}`)

func interpolate(s string, props map[string]string) string {
	// Bounded passes handle nested property references like ${a} -> ${b}.
	for range 5 {
		next := propPlaceholderRe.ReplaceAllStringFunc(s, func(match string) string {
			key := match[2 : len(match)-1]
			if val, ok := props[key]; ok {
				return val
			}
			return match
		})
		if next == s {
			break
		}
		s = next
	}
	return s
}

func extractLicenses(entries []pomLicense, props map[string]string) string {
	if len(entries) == 0 {
		return ""
	}
	seen := make(map[string]bool, len(entries))
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := strings.TrimSpace(interpolate(entry.Name, props))
		if name == "" {
			continue
		}
		// Never guess ambiguous license names: Recover maps unambiguous names
		// to SPDX, and unknown/ambiguous names are kept verbatim so they stay
		// unapproved rather than silently misclassified.
		if spdx := license.Recover(name); spdx != "" {
			name = spdx
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, " OR ")
}

func (r *Resolver) fetchPOM(ctx context.Context, group, artifact, version string) (*pomProject, error) {
	if err := r.limiter.Wait(ctx); err != nil {
		return nil, err
	}
	groupPath := strings.ReplaceAll(group, ".", "/")
	u := fmt.Sprintf("%s/%s/%s/%s/%s-%s.pom",
		r.baseURL,
		escapePathSegments(groupPath),
		url.PathEscape(artifact),
		url.PathEscape(version),
		url.PathEscape(artifact),
		url.PathEscape(version),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "BOMHort-maven-resolver")
	req.Header.Set("Accept", "application/xml, text/xml")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("maven central HTTP %d", resp.StatusCode)
	}

	dec := xml.NewDecoder(io.LimitReader(resp.Body, maxPOMSize))
	dec.CharsetReader = charsetReader
	var pom pomProject
	if err := dec.Decode(&pom); err != nil {
		return nil, fmt.Errorf("decode POM: %w", err)
	}
	return &pom, nil
}

func escapePathSegments(path string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// charsetReader decodes ISO-8859-1 / Latin-1 XML POMs without adding a
// third-party dependency (e.g. older Apache Commons POMs).
func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "iso-8859-1", "latin1", "latin-1", "us-ascii", "ascii":
		return &latin1Reader{r: input}, nil
	default:
		return nil, fmt.Errorf("unsupported XML charset %q", charset)
	}
}

type latin1Reader struct {
	r   io.Reader
	buf [1024]byte
	rem []byte
}

func (l *latin1Reader) Read(p []byte) (int, error) {
	if len(l.rem) > 0 {
		n := copy(p, l.rem)
		l.rem = l.rem[n:]
		return n, nil
	}
	n, err := l.r.Read(l.buf[:])
	if n == 0 {
		return 0, err
	}
	out := make([]byte, 0, n*2)
	var enc [utf8.UTFMax]byte
	for _, b := range l.buf[:n] {
		w := utf8.EncodeRune(enc[:], rune(b))
		out = append(out, enc[:w]...)
	}
	copied := copy(p, out)
	if copied < len(out) {
		l.rem = out[copied:]
	}
	return copied, err
}

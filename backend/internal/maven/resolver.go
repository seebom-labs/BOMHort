// Package maven resolves unknown Maven package licenses from the POM published
// on Maven Central.
//
// deps.dev reports the license an artifact publishes itself; many artifacts
// declare none and inherit it from a parent POM, often several levels up
// (e.g. org.apache.commons:commons-pool2). This resolver walks that chain:
//
//	https://repo1.maven.org/maven2/{group path}/{artifact}/{version}/{artifact}-{version}.pom
//
// The first POM in the chain with a <licenses> entry wins. Declared licenses in
// the SBOM are never overridden (D1): this only fills NOASSERTION/NONE/empty.
package maven

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/internal/ratelimit"
)

const (
	// DefaultBaseURL is the Maven Central repository.
	DefaultBaseURL = "https://repo1.maven.org/maven2"

	defaultRate  = 5.0
	defaultBurst = 10

	// maxResponseSize bounds one POM. POMs are a few KB; the cap only stops a
	// misrouted or hostile response from being buffered without limit.
	maxResponseSize = 10 << 20

	// maxParentDepth bounds the parent chain. Real chains are a handful of
	// levels; deeper means malformed or cyclic metadata, which is not cached.
	maxParentDepth = 10
)

// Resolver resolves Maven package licenses from parent POMs.
type Resolver struct {
	baseURL    string
	httpClient *http.Client
	limiter    *ratelimit.TokenBucket
	license.ResolverCache
}

// NewResolver creates a resolver against Maven Central.
func NewResolver() *Resolver { return NewResolverWithBaseURL(DefaultBaseURL) }

// NewResolverWithBaseURL creates a resolver against a custom repository (or an
// httptest server).
func NewResolverWithBaseURL(baseURL string) *Resolver {
	return &Resolver{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Timeout: 15 * time.Second},
		limiter:    ratelimit.NewTokenBucket(defaultRate, defaultBurst),
	}
}

// ExtractMavenPackage parses "pkg:maven/group/artifact@version". The version
// may be empty ("" means the caller has nothing to fetch with). ok is false for
// another ecosystem or a coordinate that cannot be a repository path.
func ExtractMavenPackage(purl string) (group, artifact, version string, ok bool) {
	const prefix = "pkg:maven/"
	if !strings.HasPrefix(purl, prefix) {
		return "", "", "", false
	}
	rest := purl[len(prefix):]
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest, version = rest[:i], rest[i+1:]
	}
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 {
		return "", "", "", false
	}
	group, errG := url.PathUnescape(parts[0])
	artifact, errA := url.PathUnescape(parts[1])
	version, errV := url.PathUnescape(version)
	if errG != nil || errA != nil || errV != nil {
		return "", "", "", false
	}
	group = strings.TrimSpace(group)
	artifact = strings.TrimSpace(artifact)
	version = strings.TrimSpace(version)
	if !validGroup(group) || !validSegment(artifact) {
		return "", "", "", false
	}
	if version != "" && !license.ValidVersion(version) {
		return "", "", "", false
	}
	return group, artifact, version, true
}

func validGroup(group string) bool {
	if group == "" {
		return false
	}
	for _, segment := range strings.Split(group, ".") {
		if !validSegment(segment) {
			return false
		}
	}
	return true
}

// validSegment keeps a coordinate usable as one URL path segment: letters,
// digits and the separators Maven coordinates actually use, never "." or "..".
func validSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return true
}

func cacheKey(group, artifact, version string) string {
	if version == "" {
		return group + ":" + artifact + "@*"
	}
	return group + ":" + artifact + "@" + version
}

// Resolve returns the license of a Maven package, following the parent chain,
// or "". A PURL without a version is not looked up: the POM path needs one.
func (r *Resolver) Resolve(ctx context.Context, purl string) string {
	group, artifact, version, ok := ExtractMavenPackage(purl)
	if !ok || version == "" {
		return ""
	}
	key := cacheKey(group, artifact, version)
	if lic, _, found := r.Load(key); found {
		return lic
	}
	lic, reason := r.resolveChain(ctx, coordinates{group: group, artifact: artifact, version: version})
	r.StoreResult(key, lic, reason)
	if lic != "" {
		log.Printf("  Maven license resolved: %s → %s", key, lic)
	}
	return lic
}

// Explain reports why a Maven PURL stayed unresolved. handled is false for
// other ecosystems. A Maven license is always the exact version's, so latest
// is false.
func (r *Resolver) Explain(purl string) (handled bool, reason string, latest bool) {
	group, artifact, version, ok := ExtractMavenPackage(purl)
	if !ok {
		return false, "", false
	}
	return true, r.Reason(cacheKey(group, artifact, version)), false
}

type coordinates struct {
	group    string
	artifact string
	version  string
}

func (c coordinates) String() string { return c.group + ":" + c.artifact + ":" + c.version }

// resolveChain walks from the artifact's POM up the parent chain until a POM
// declares a license. A 404 is not-published; a POM without any license in the
// chain is no-license-upstream. Transient failures, cycles and chains deeper
// than maxParentDepth return no definite answer and are not cached.
func (r *Resolver) resolveChain(ctx context.Context, start coordinates) (string, string) {
	current := start
	visited := make(map[string]bool, maxParentDepth+1)
	for depth := 0; depth <= maxParentDepth; depth++ {
		if visited[current.String()] {
			return "", ""
		}
		visited[current.String()] = true

		p, status := r.fetchPOM(ctx, current)
		switch status {
		case fetchNotFound:
			// The artifact itself missing is a definite "not published";
			// a missing parent is broken metadata and gets no negative cache.
			if depth == 0 {
				return "", license.ReasonNotPublished
			}
			return "", ""
		case fetchError:
			return "", ""
		}

		props := p.properties(current)
		if lic := p.licenseExpression(props); lic != "" {
			return lic, ""
		}
		parent := p.parentCoordinates(props)
		if parent == nil {
			return "", license.ReasonNoLicenseUpstream
		}
		current = *parent
	}
	return "", ""
}

type fetchStatus int

const (
	fetchOK fetchStatus = iota
	fetchNotFound
	fetchError
)

func (r *Resolver) fetchPOM(ctx context.Context, co coordinates) (*pom, fetchStatus) {
	if err := r.limiter.Wait(ctx); err != nil {
		return nil, fetchError
	}
	groupPath := strings.ReplaceAll(co.group, ".", "/")
	target := fmt.Sprintf("%s/%s/%s/%s/%s-%s.pom", r.baseURL, groupPath,
		url.PathEscape(co.artifact), url.PathEscape(co.version),
		url.PathEscape(co.artifact), url.PathEscape(co.version))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fetchError
	}
	req.Header.Set("Accept", "application/xml")
	req.Header.Set("User-Agent", "bomhort-license-resolver")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		log.Printf("  Maven request failed for %s: %v", co, err)
		return nil, fetchError
	}
	defer resp.Body.Close() //nolint:errcheck // read-only request

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, fetchNotFound
	default:
		return nil, fetchError
	}

	var p pom
	decoder := xml.NewDecoder(io.LimitReader(resp.Body, maxResponseSize))
	// XML only requires UTF-8/UTF-16, but older Maven POMs declare
	// ISO-8859-1 (e.g. commons-parent 64). Without a CharsetReader the
	// decoder refuses the document and the license is lost.
	decoder.CharsetReader = charsetReader
	if err := decoder.Decode(&p); err != nil {
		log.Printf("  Maven POM for %s is not parseable: %v", co, err)
		return nil, fetchError
	}
	return &p, fetchOK
}

// charsetReader decodes the encodings Maven POMs actually declare. Anything
// else is refused rather than decoded as garbage.
func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "utf-8", "utf8", "us-ascii", "ascii":
		return input, nil
	case "iso-8859-1", "iso8859-1", "latin1":
		return &latin1Reader{r: input}, nil
	default:
		return nil, fmt.Errorf("unsupported charset %q", charset)
	}
}

// latin1Reader converts ISO-8859-1 to UTF-8: every byte is its code point, and
// bytes above 0x7f become two UTF-8 bytes.
type latin1Reader struct {
	r          io.Reader
	pending    []byte
	pendingErr error
}

func (l *latin1Reader) Read(p []byte) (int, error) {
	for len(l.pending) == 0 {
		if l.pendingErr != nil {
			return 0, l.pendingErr
		}
		var raw [512]byte
		n, err := l.r.Read(raw[:])
		for _, b := range raw[:n] {
			if b < 0x80 {
				l.pending = append(l.pending, b)
			} else {
				l.pending = append(l.pending, 0xC0|b>>6, 0x80|b&0x3F)
			}
		}
		l.pendingErr = err
		if len(l.pending) == 0 && err != nil {
			return 0, err
		}
	}
	n := copy(p, l.pending)
	l.pending = l.pending[n:]
	return n, nil
}

// pom is the subset of a Maven project descriptor the resolver needs.
type pom struct {
	Parent     pomParent    `xml:"parent"`
	GroupID    string       `xml:"groupId"`
	ArtifactID string       `xml:"artifactId"`
	Version    string       `xml:"version"`
	Properties pomProps     `xml:"properties"`
	Licenses   []pomLicense `xml:"licenses>license"`
}

type pomParent struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

type pomLicense struct {
	Name string `xml:"name"`
}

// pomProps collects <properties> without a schema: every child is a key.
type pomProps struct {
	Entries []pomProp `xml:",any"`
}

type pomProp struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

// properties builds the interpolation context: the POM's own coordinates
// (defaulted from its parent), the legacy pom.* aliases and the declared
// <properties>. Maven resolves ${project.version} and friends this way.
func (p *pom) properties(own coordinates) map[string]string {
	groupID := firstNonEmpty(p.GroupID, p.Parent.GroupID, own.group)
	artifactID := firstNonEmpty(p.ArtifactID, own.artifact)
	version := firstNonEmpty(p.Version, p.Parent.Version, own.version)
	parentGroup := firstNonEmpty(p.Parent.GroupID, groupID)
	parentVersion := firstNonEmpty(p.Parent.Version, version)

	props := make(map[string]string, len(p.Properties.Entries)+10)
	for _, e := range p.Properties.Entries {
		if name := e.XMLName.Local; name != "" {
			props[name] = strings.TrimSpace(e.Value)
		}
	}
	for _, prefix := range []string{"project", "pom"} {
		props[prefix+".groupId"] = groupID
		props[prefix+".artifactId"] = artifactID
		props[prefix+".version"] = version
		props[prefix+".parent.groupId"] = parentGroup
		props[prefix+".parent.artifactId"] = p.Parent.ArtifactID
		props[prefix+".parent.version"] = parentVersion
	}
	return props
}

var propertyRef = regexp.MustCompile(`\$\{[^}]+\}`)

// interpolate expands ${...} references until none changes, so a property that
// points at another property resolves. Unknown references stay verbatim: the
// caller treats a coordinate that still contains one as unusable.
func interpolate(s string, props map[string]string) string {
	for i := 0; i < 8; i++ {
		changed := false
		s = propertyRef.ReplaceAllStringFunc(s, func(ref string) string {
			value, ok := props[ref[2:len(ref)-1]]
			if !ok || value == ref {
				return ref
			}
			changed = true
			return value
		})
		if !changed {
			break
		}
	}
	return strings.TrimSpace(s)
}

// licenseExpression joins the POM's licenses with OR: Maven lists the licenses
// a project may be used under (dual licensing), not obligations that all apply.
// A name that is not unambiguously an SPDX license is kept verbatim; the
// pipeline normalizes it and never guesses an ambiguous one (D3).
func (p *pom) licenseExpression(props map[string]string) string {
	var parts []string
	seen := make(map[string]bool, len(p.Licenses))
	for _, l := range p.Licenses {
		name := interpolate(strings.TrimSpace(l.Name), props)
		if name == "" || strings.Contains(name, "${") {
			continue
		}
		lic := license.Recover(name)
		if lic == "" {
			lic = name
		}
		if seen[lic] {
			continue
		}
		seen[lic] = true
		parts = append(parts, lic)
	}
	return strings.Join(parts, " OR ")
}

// parentCoordinates returns the next POM in the chain, or nil when the POM has
// no usable parent. A parent without a groupId inherits the child's.
func (p *pom) parentCoordinates(props map[string]string) *coordinates {
	if strings.TrimSpace(p.Parent.ArtifactID) == "" {
		return nil
	}
	group := interpolate(firstNonEmpty(p.Parent.GroupID, p.GroupID), props)
	artifact := interpolate(p.Parent.ArtifactID, props)
	version := interpolate(p.Parent.Version, props)
	if !validGroup(group) || !validSegment(artifact) || !license.ValidVersion(version) {
		return nil
	}
	return &coordinates{group: group, artifact: artifact, version: version}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

package osvsnapshot

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

// Snapshot is an opened, immutable snapshot. It is safe for concurrent use.
type Snapshot struct {
	manifest Manifest
	zips     []*zip.ReadCloser
	refs     map[string]recordRef
	idx      fileIndex
	covers   map[string]bool

	mu      sync.Mutex
	users   int
	retired bool
}

type recordRef struct {
	file  int
	entry *zip.File
}

// Open opens the active snapshot in dir. Every file is checked against the
// manifest (size and sha256) before it is used: a snapshot that was changed
// or truncated after activation is unavailable, not partially read.
func Open(dir string) (*Snapshot, error) {
	id, err := readCurrent(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if id == "" {
		return nil, fmt.Errorf("%w: none has been activated in %s", ErrUnavailable, dir)
	}
	m, err := readManifest(dir, id)
	if err != nil {
		return nil, fmt.Errorf("%w: snapshot %s: %v", ErrUnavailable, id, err)
	}
	s, err := open(snapshotPath(dir, id), m)
	if err != nil {
		return nil, fmt.Errorf("%w: snapshot %s: %v", ErrUnavailable, id, err)
	}
	return s, nil
}

func open(path string, m Manifest) (*Snapshot, error) {
	s := &Snapshot{
		manifest: m,
		refs:     map[string]recordRef{},
		idx: fileIndex{
			Packages:  map[string][]string{},
			Releases:  map[string][]string{},
			Codenames: map[string][]string{},
		},
		covers: map[string]bool{},
	}
	for i, f := range m.Files {
		if err := verifyFile(filepath.Join(path, f.Name), f.Size, f.SHA256); err != nil {
			s.close()
			return nil, err
		}
		idxPath := filepath.Join(path, f.Name+indexSuffix)
		if err := verifyFile(idxPath, f.IndexSize, f.IndexSHA256); err != nil {
			s.close()
			return nil, err
		}
		zr, err := zip.OpenReader(filepath.Join(path, f.Name))
		if err != nil {
			s.close()
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		s.zips = append(s.zips, zr)
		var fi fileIndex
		if err := readJSON(idxPath, &fi); err != nil {
			s.close()
			return nil, err
		}
		entries := make(map[string]*zip.File, len(zr.File))
		for _, zf := range zr.File {
			entries[zf.Name] = zf
		}
		if err := s.idx.merge(&fi, i, s.refs, entries); err != nil {
			s.close()
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		s.covers[f.Ecosystem] = true
	}
	return s, nil
}

func verifyFile(path string, size int64, sum string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != sum {
		return fmt.Errorf("%s does not match the manifest", filepath.Base(path))
	}
	return nil
}

// Manifest returns the snapshot's manifest.
func (s *Snapshot) Manifest() Manifest { return s.manifest }

// Covers reports whether the snapshot holds the advisories of ecosystem.
func (s *Snapshot) Covers(ecosystem string) bool {
	return s.manifest.Global || s.covers[ecosystem]
}

// knowsRelease reports whether the snapshot has records for the package's
// distro release at all. A release it has none for (Alpine edge, a new
// Debian) would otherwise match nothing and look clean.
func (s *Snapshot) knowsRelease(id advisory.Identity) bool {
	for _, r := range s.idx.Releases[id.Ecosystem] {
		if ok, _ := id.ReleaseApplies(r, ""); ok {
			return true
		}
	}
	for _, c := range s.idx.Codenames[id.Ecosystem] {
		if ok, _ := id.ReleaseApplies("", c); ok {
			return true
		}
	}
	return false
}

// Match is what the snapshot says about one PURL.
type Match struct {
	// Ecosystem is the OSV export the PURL belongs to, "" when none.
	Ecosystem string
	// IDs are the advisories that affect the PURL.
	IDs []string
	// Incomplete is why the PURL could not be fully evaluated, "" when it
	// was. A PURL can have findings and still be incomplete.
	Incomplete string
}

// Match evaluates purls. An error means the snapshot could not be read; the
// result must not be used then.
//
// PURLs are grouped by package key (an image's libssl3, libcrypto3 and
// openssl all share the source package openssl), and each candidate record
// is read once per group and dropped after it was evaluated. Memory stays at
// one record however many records a package has: Debian's linux has more
// than 9,000.
func (s *Snapshot) Match(ctx context.Context, purls []string) ([]Match, error) {
	out := make([]Match, len(purls))
	ids := make([]advisory.Identity, len(purls))
	groups := map[string][]int{}
	var keys []string
	for i, raw := range purls {
		id, reason := advisory.LocalIdentity(raw)
		out[i].Ecosystem = id.Ecosystem
		switch {
		case reason != "":
			out[i].Incomplete = reason
		case !s.Covers(id.Ecosystem):
			out[i].Incomplete = ReasonNotInSnapshot
		case id.Distro() && !s.knowsRelease(id):
			out[i].Incomplete = advisory.ReasonMissingRelease
		default:
			ids[i] = id
			if _, ok := groups[id.Key]; !ok {
				keys = append(keys, id.Key)
			}
			groups[id.Key] = append(groups[id.Key], i)
		}
	}
	for _, key := range keys {
		for _, vid := range s.idx.Packages[key] {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			e, err := s.record(vid)
			if err != nil {
				return nil, err
			}
			for _, i := range groups[key] {
				v := advisory.EvaluateLocal(*e, ids[i])
				switch {
				case v.Affected:
					out[i].IDs = append(out[i].IDs, e.ID)
				case v.Incomplete != "" && out[i].Incomplete == "":
					out[i].Incomplete = v.Incomplete
				}
			}
		}
	}
	for i := range out {
		sort.Strings(out[i].IDs)
	}
	return out, nil
}

func (s *Snapshot) record(id string) (*osv.VulnEntry, error) {
	ref, ok := s.refs[id]
	if !ok {
		return nil, fmt.Errorf("%w: index names %s, which no export contains", ErrUnavailable, id)
	}
	e, err := readRecord(ref.entry)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrUnavailable, s.manifest.Files[ref.file].Name, err)
	}
	return &e, nil
}

// QueryBatch is Match in the shape of osv.Client.QueryBatch: one result per
// PURL, carrying the advisory ids.
func (s *Snapshot) QueryBatch(ctx context.Context, purls []string) (*osv.BatchResponse, error) {
	matches, err := s.Match(ctx, purls)
	if err != nil {
		return nil, err
	}
	return batchResponse(matches), nil
}

func batchResponse(matches []Match) *osv.BatchResponse {
	resp := &osv.BatchResponse{Results: make([]osv.QueryResult, len(matches))}
	for i, m := range matches {
		for _, id := range m.IDs {
			resp.Results[i].Vulns = append(resp.Results[i].Vulns, osv.VulnEntry{ID: id})
		}
	}
	return resp
}

// HydrateVulns returns the full records of the ids the snapshot contains,
// from the same snapshot the ids were matched in. Ids it does not contain
// (a feed's CVE alias, say) are left out, as osv.Client does for ids it
// cannot fetch; a record that cannot be read is an error.
func (s *Snapshot) HydrateVulns(ctx context.Context, ids []string) (map[string]*osv.VulnEntry, error) {
	out := make(map[string]*osv.VulnEntry, len(ids))
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, ok := s.refs[id]; !ok {
			continue
		}
		e, err := s.record(id)
		if err != nil {
			return nil, err
		}
		out[id] = e
	}
	return out, nil
}

func (s *Snapshot) acquire() {
	s.mu.Lock()
	s.users++
	s.mu.Unlock()
}

func (s *Snapshot) release() {
	s.mu.Lock()
	s.users--
	done := s.retired && s.users == 0
	s.mu.Unlock()
	if done {
		s.close()
	}
}

// retire closes the snapshot once its last user is done.
func (s *Snapshot) retire() {
	s.mu.Lock()
	s.retired = true
	done := s.users == 0
	s.mu.Unlock()
	if done {
		s.close()
	}
}

func (s *Snapshot) close() {
	for _, z := range s.zips {
		_ = z.Close()
	}
	s.zips = nil
}

// Close closes a snapshot obtained from Open.
func (s *Snapshot) Close() { s.retire() }

// Coverage counts what an evaluation could and could not check. It holds no
// package names.
type Coverage struct {
	// Checked is the number of PURLs evaluated, Incomplete how many of them
	// could not be fully evaluated.
	Checked    int `json:"checked"`
	Incomplete int `json:"incomplete"`
	// Reasons counts the incomplete PURLs per reason.
	Reasons map[string]int `json:"reasons,omitempty"`
	// MissingEcosystems are ecosystems PURLs belonged to that the snapshot
	// does not contain.
	MissingEcosystems []string `json:"missing_ecosystems,omitempty"`
}

// Add counts matches.
func (c *Coverage) Add(matches []Match) {
	for _, m := range matches {
		c.Checked++
		if m.Incomplete == "" {
			continue
		}
		c.Incomplete++
		if c.Reasons == nil {
			c.Reasons = map[string]int{}
		}
		c.Reasons[m.Incomplete]++
		if m.Incomplete == ReasonNotInSnapshot && m.Ecosystem != "" {
			c.addMissing(m.Ecosystem)
		}
	}
}

func (c *Coverage) addMissing(eco string) {
	i := sort.SearchStrings(c.MissingEcosystems, eco)
	if i < len(c.MissingEcosystems) && c.MissingEcosystems[i] == eco {
		return
	}
	c.MissingEcosystems = append(c.MissingEcosystems, "")
	copy(c.MissingEcosystems[i+1:], c.MissingEcosystems[i:])
	c.MissingEcosystems[i] = eco
}

// Complete reports whether every PURL was fully evaluated.
func (c Coverage) Complete() bool { return c.Incomplete == 0 }

// Summary lists the incomplete reasons with their counts, for logs:
// "missing-release=2, unsupported-ecosystem=9".
func (c Coverage) Summary() string {
	reasons := make([]string, 0, len(c.Reasons))
	for r := range c.Reasons {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	parts := make([]string, len(reasons))
	for i, r := range reasons {
		parts[i] = fmt.Sprintf("%s=%d", r, c.Reasons[r])
	}
	if len(c.MissingEcosystems) > 0 {
		parts = append(parts, "missing ecosystems: "+strings.Join(c.MissingEcosystems, ", "))
	}
	return strings.Join(parts, ", ")
}

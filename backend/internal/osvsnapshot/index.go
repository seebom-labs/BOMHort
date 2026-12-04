package osvsnapshot

import (
	"archive/zip"
	"fmt"
	"io"
	"sort"
	"strings"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

// maxRecordBytes bounds one advisory inside an export. The largest osv.dev
// records (kernel CVEs with hundreds of affected entries) are well below it.
const maxRecordBytes = 64 << 20

// fileIndex is what Sync learns about one export while validating it, so a
// lookup never has to scan the archive.
type fileIndex struct {
	// Records maps an advisory id to its entry in the archive.
	Records map[string]string `json:"records"`
	// Packages maps a package key (advisory.LocalKeys) to the ids of the
	// advisories with an entry for it. Withdrawn advisories are not in it.
	Packages map[string][]string `json:"packages"`
	// Releases and Codenames are the distro releases the export has
	// records for, per ecosystem ("Debian" → ["11", "12"]).
	Releases  map[string][]string `json:"releases"`
	Codenames map[string][]string `json:"codenames"`
}

type indexStats struct {
	records, withdrawn int
}

// indexArchive validates an export and indexes it. Every record is read in
// full: archive/zip checks each entry's size and CRC while reading, and the
// JSON has to parse as an OSV record with an id. maxUncompressed bounds the
// archive's total uncompressed size, so a hostile or broken archive cannot
// exhaust the disk or memory of the validator.
func indexArchive(path string, maxUncompressed int64) (*fileIndex, indexStats, error) {
	var st indexStats
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, st, fmt.Errorf("not a valid zip archive: %w", err)
	}
	defer zr.Close()

	idx := &fileIndex{
		Records:   map[string]string{},
		Packages:  map[string][]string{},
		Releases:  map[string][]string{},
		Codenames: map[string][]string{},
	}
	releases := map[string]map[string]struct{}{}
	codenames := map[string]map[string]struct{}{}
	var total int64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		if f.UncompressedSize64 > maxRecordBytes {
			return nil, st, fmt.Errorf("%s: record larger than %d bytes", f.Name, maxRecordBytes)
		}
		total += int64(f.UncompressedSize64)
		if maxUncompressed > 0 && total > maxUncompressed {
			return nil, st, fmt.Errorf("archive exceeds the uncompressed size limit of %d bytes", maxUncompressed)
		}
		e, err := readRecord(f)
		if err != nil {
			return nil, st, err
		}
		st.records++
		if e.Withdrawn != "" {
			st.withdrawn++
			continue
		}
		if _, dup := idx.Records[e.ID]; dup {
			continue
		}
		idx.Records[e.ID] = f.Name
		for _, k := range advisory.LocalKeys(e) {
			idx.Packages[k] = append(idx.Packages[k], e.ID)
		}
		for _, r := range advisory.RecordReleases(e) {
			addTo(releases, r.Ecosystem, r.Release)
			addTo(codenames, r.Ecosystem, r.Codename)
		}
	}
	idx.Releases = sortedSets(releases)
	idx.Codenames = sortedSets(codenames)
	return idx, st, nil
}

func readRecord(f *zip.File) (osv.VulnEntry, error) {
	var e osv.VulnEntry
	rc, err := f.Open()
	if err != nil {
		return e, fmt.Errorf("%s: %w", f.Name, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxRecordBytes+1))
	if err != nil {
		return e, fmt.Errorf("%s: %w", f.Name, err)
	}
	if len(data) > maxRecordBytes {
		return e, fmt.Errorf("%s: record larger than %d bytes", f.Name, maxRecordBytes)
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return e, fmt.Errorf("%s: invalid OSV record: %w", f.Name, err)
	}
	if strings.TrimSpace(e.ID) == "" {
		return e, fmt.Errorf("%s: OSV record without an id", f.Name)
	}
	return e, nil
}

func addTo(sets map[string]map[string]struct{}, key, v string) {
	if v == "" {
		return
	}
	if sets[key] == nil {
		sets[key] = map[string]struct{}{}
	}
	sets[key][v] = struct{}{}
}

func sortedSets(sets map[string]map[string]struct{}) map[string][]string {
	out := make(map[string][]string, len(sets))
	for k, set := range sets {
		vs := make([]string, 0, len(set))
		for v := range set {
			vs = append(vs, v)
		}
		sort.Strings(vs)
		out[k] = vs
	}
	return out
}

// merge adds another export's index. An advisory published in several
// exports (a GHSA covering npm and PyPI) is read from the first.
func (idx *fileIndex) merge(other *fileIndex, file int, refs map[string]recordRef, zf map[string]*zip.File) error {
	for id, name := range other.Records {
		if _, ok := refs[id]; ok {
			continue
		}
		f, ok := zf[name]
		if !ok {
			return fmt.Errorf("index names %s, which the archive does not contain", name)
		}
		refs[id] = recordRef{file: file, entry: f}
	}
	for k, ids := range other.Packages {
		idx.Packages[k] = appendUnique(idx.Packages[k], ids)
	}
	for k, vs := range other.Releases {
		idx.Releases[k] = appendUnique(idx.Releases[k], vs)
	}
	for k, vs := range other.Codenames {
		idx.Codenames[k] = appendUnique(idx.Codenames[k], vs)
	}
	return nil
}

func appendUnique(dst, src []string) []string {
	if len(dst) == 0 {
		return append([]string(nil), src...)
	}
	seen := make(map[string]struct{}, len(dst))
	for _, v := range dst {
		seen[v] = struct{}{}
	}
	for _, v := range src {
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			dst = append(dst, v)
		}
	}
	return dst
}

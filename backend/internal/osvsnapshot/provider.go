package osvsnapshot

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

// pullInterval is how often a consumer asks the shared store whether a new
// snapshot was published. Only a small pointer object is read when nothing
// changed.
const pullInterval = time.Minute

// Provider hands out the active snapshot to the parsing worker and the
// cve-refresher. Each Begin pins one snapshot for one evaluation run; a newer
// snapshot activated meanwhile is picked up by the next run, and the old one
// is closed once no run uses it any more.
type Provider struct {
	dir    string
	remote *Location

	mu       sync.Mutex
	cur      *Snapshot
	curID    string
	lastPull time.Time
}

// NewProvider returns a provider for the snapshot directory dir. With remote
// set, dir is this process's own copy of the snapshot published there.
func NewProvider(dir string, remote *Location) *Provider {
	return &Provider{dir: dir, remote: remote}
}

// Begin starts an evaluation run on the active snapshot. The error wraps
// ErrUnavailable when there is no usable snapshot.
func (p *Provider) Begin(ctx context.Context) (*Scan, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.remote != nil && time.Since(p.lastPull) >= pullInterval {
		if _, err := Pull(ctx, p.dir, p.remote); err != nil {
			if errors.Is(err, ErrUnavailable) || p.cur == nil {
				return nil, err
			}
			// The store is unreachable, but the copy here is a complete
			// snapshot; its age is reported by the sync status.
			log.Printf("WARNING: OSV snapshot store not reachable, evaluating against local copy %s: %v", p.curID, err)
		} else {
			p.lastPull = time.Now()
		}
	}

	id, err := readCurrent(p.dir)
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	if p.cur == nil || id != p.curID {
		s, err := Open(p.dir)
		if err != nil {
			return nil, err
		}
		if p.cur != nil {
			p.cur.retire()
		}
		// Open reads current.json itself; a sync may have switched it
		// in between, so remember what was actually opened.
		p.cur, p.curID = s, s.Manifest().ID
	}
	p.cur.acquire()
	return &Scan{snap: p.cur}, nil
}

// Close closes the provider's snapshot once running scans are done.
func (p *Provider) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cur != nil {
		p.cur.retire()
		p.cur, p.curID = nil, ""
	}
}

// Scan is one evaluation run against one snapshot. It offers the calls the
// OSV consumers make (QueryBatch, HydrateVulns, GetVulnerability), all
// answered from the same snapshot, and counts the coverage of the PURLs it
// was asked about.
type Scan struct {
	snap *Snapshot

	mu       sync.Mutex
	coverage Coverage
	closed   bool
}

// Snapshot returns the manifest of the snapshot the scan runs against.
func (s *Scan) Snapshot() Manifest { return s.snap.Manifest() }

// QueryBatch matches purls; see Snapshot.Match.
func (s *Scan) QueryBatch(ctx context.Context, purls []string) (*osv.BatchResponse, error) {
	matches, err := s.snap.Match(ctx, purls)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.coverage.Add(matches)
	s.mu.Unlock()
	return batchResponse(matches), nil
}

// HydrateVulns returns full records from the scan's snapshot.
func (s *Scan) HydrateVulns(ctx context.Context, ids []string) (map[string]*osv.VulnEntry, error) {
	return s.snap.HydrateVulns(ctx, ids)
}

// GetVulnerability returns one record from the scan's snapshot. An id the
// snapshot has no record for is osv.ErrNotFound, as osv.Client answers for
// an id osv.dev does not know; a record that cannot be read is an error.
func (s *Scan) GetVulnerability(ctx context.Context, id string) (*osv.VulnEntry, error) {
	recs, err := s.snap.HydrateVulns(ctx, []string{id})
	if err != nil {
		return nil, err
	}
	if e := recs[id]; e != nil {
		return e, nil
	}
	return nil, fmt.Errorf("%w: %s", osv.ErrNotFound, id)
}

// Coverage returns what the scan could and could not evaluate so far.
func (s *Scan) Coverage() Coverage {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.coverage
	if c.Reasons != nil {
		c.Reasons = make(map[string]int, len(s.coverage.Reasons))
		for k, v := range s.coverage.Reasons {
			c.Reasons[k] = v
		}
	}
	c.MissingEcosystems = append([]string(nil), s.coverage.MissingEcosystems...)
	return c
}

// Close ends the run.
func (s *Scan) Close() {
	s.mu.Lock()
	closed := s.closed
	s.closed = true
	s.mu.Unlock()
	if !closed {
		s.snap.release()
	}
}

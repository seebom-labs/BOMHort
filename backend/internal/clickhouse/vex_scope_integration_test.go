package clickhouse

// Integration test of ResolveSBOMsByProductRef against a real ClickHouse
// instance. Skipped without CLICKHOUSE_HOST like the other query tests.

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// An OpenVEX product is most often identified by its purl, which a CycloneDX
// SBOM records as the root component's purl (sboms.root_purl). A statement
// naming it must be scoped to that SBOM, not stored unscoped.
func TestResolveSBOMsByProductRefRootPURLSeeded(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	n := rand.Intn(900000) + 100000
	rootPURL := fmt.Sprintf("pkg:generic/vex-root-%d@1.0.0", n)
	insert := func(id uuid.UUID, name, root, hash string, ingested time.Time) {
		t.Helper()
		if err := c.InsertSBOM(ctx, &models.SBOM{
			SBOMID: id, SourceFile: name + ".cdx.json", SHA256Hash: hash,
			DocumentName: name, SPDXVersion: "CycloneDX-1.5", CreationDate: ingested,
			CreatorTools: []string{}, Tags: []string{}, RootPURL: root, IngestedAt: ingested,
		}); err != nil {
			t.Fatalf("InsertSBOM: %v", err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	name := fmt.Sprintf("vex-root-%d", n)
	newHash := fmt.Sprintf("vex-root-new-%d", n)
	older, newer, newerCopy, other := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	insert(older, name, rootPURL, fmt.Sprintf("vex-root-old-%d", n), now.Add(-3*time.Hour))
	insert(newer, name, rootPURL, newHash, now.Add(-1*time.Hour))     // a rescan of the same product
	insert(newerCopy, name, rootPURL, newHash, now.Add(-2*time.Hour)) // the same document uploaded for another owner
	insert(other, fmt.Sprintf("vex-other-%d", n), "", fmt.Sprintf("vex-other-%d", n), now)

	targets, err := c.ResolveSBOMsByProductRef(ctx, rootPURL)
	if err != nil {
		t.Fatalf("ResolveSBOMsByProductRef(root purl): %v", err)
	}
	var got []string
	for _, target := range targets {
		got = append(got, target.SBOMID)
	}
	// The newest SBOM first, then its content-hash copy; the older scan of
	// the same product has another hash and stays unscoped.
	want := []string{newer.String(), newerCopy.String()}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("root purl resolved to %v, want %v", got, want)
	}

	// An empty root_purl never matches an empty or unrelated ref.
	if targets, err := c.ResolveSBOMsByProductRef(ctx, fmt.Sprintf("pkg:generic/vex-missing-%d@1.0.0", n)); err != nil || len(targets) != 0 {
		t.Fatalf("unknown purl resolved to (%v, %v), want no match", targets, err)
	}
}

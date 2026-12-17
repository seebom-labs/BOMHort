package clickhouse

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestContentClonesKeepDistinctHashesWithSameImageSeeded(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	digest := "sha256:" + strings.Repeat("a", 64)
	var ids []uuid.UUID
	t.Cleanup(func() {
		for _, table := range []string{"sboms", "sbom_packages"} {
			if err := c.Conn.Exec(ctx, "ALTER TABLE "+table+" DELETE WHERE sbom_id IN (?) SETTINGS mutations_sync = 1", ids); err != nil {
				t.Errorf("cleanup %s: %v", table, err)
			}
		}
	})
	var cloned []string
	for _, hash := range []string{strings.Repeat("a", 64), strings.Repeat("b", 64)} {
		sourceID := uuid.New()
		ids = append(ids, sourceID)
		source := models.SBOM{
			SBOMID: sourceID, IngestedAt: time.Now(), SHA256Hash: hash,
			ImageRef: "example.com/app:1", ImageDigest: digest, Project: sourceID.String(),
		}
		if err := c.InsertSBOM(ctx, &source); err != nil {
			t.Fatal(err)
		}
		ref := ImageSBOMRef{SBOMID: sourceID, SHA256Hash: hash, ImageRef: source.ImageRef, ImageDigest: digest}
		// The content key is independent of the requested image metadata.
		id, err := c.CloneImageSBOM(ctx, ref, hash, digest, source.ImageRef, "", "", "", "", "target", "", "", "", nil, "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, uuid.MustParse(id))
		cloned = append(cloned, id)
	}
	if cloned[0] == cloned[1] {
		t.Fatal("different content hashes overwrote the same clone")
	}
	var count uint64
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM sboms FINAL WHERE sbom_id IN (?)", cloned).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("stored content clones = %d, want 2", count)
	}
}

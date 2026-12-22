package clickhouse

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestQuerySBOMSourceFileNotFoundSeeded checks that an unknown SBOM is reported as
// ErrSBOMNotFound, which the download handler answers with 404, and not as a
// generic error it would answer with 500 (#758).
//
// Writes to sboms, so run it only against a disposable database. Skipped
// unless CLICKHOUSE_HOST is set. Named *Seeded so CI's ClickHouse smoke test runs it.
func TestQuerySBOMSourceFileNotFoundSeeded(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sbomID := uuid.New()
	source := "integration-test/" + sbomID.String() + ".spdx.json"
	t.Cleanup(func() {
		_ = c.Conn.Exec(context.Background(),
			"ALTER TABLE sboms DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", sbomID)
	})
	if err := c.InsertSBOM(ctx, &models.SBOM{
		IngestedAt:   time.Now(),
		SBOMID:       sbomID,
		SourceFile:   source,
		SPDXVersion:  "SPDX-2.3",
		DocumentName: "source-file-test",
		SHA256Hash:   uuid.NewString(),
		CreationDate: time.Now(),
	}); err != nil {
		t.Fatalf("InsertSBOM: %v", err)
	}

	got, err := c.QuerySBOMSourceFile(ctx, sbomID.String())
	if err != nil || got != source {
		t.Fatalf("QuerySBOMSourceFile(existing) = %q, %v; want %q, nil", got, err, source)
	}

	got, err = c.QuerySBOMSourceFile(ctx, uuid.NewString())
	if !errors.Is(err, ErrSBOMNotFound) || got != "" {
		t.Fatalf("QuerySBOMSourceFile(unknown) = %q, %v; want \"\", ErrSBOMNotFound", got, err)
	}
}

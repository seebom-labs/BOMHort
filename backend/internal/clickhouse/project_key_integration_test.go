package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestProjectKeyStripsDocumentVersionIntegration covers rows that carry no
// project label, so the project falls back to the document name. CycloneDX
// stores "name version"; every version must still list as one project.
func TestProjectKeyStripsDocumentVersionIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	name := "projkey-" + uuid.NewString()
	now := time.Now().UTC()
	add := func(docName, version string, at time.Time) {
		t.Helper()
		id := uuid.New()
		if err := c.InsertSBOM(ctx, &models.SBOM{
			SBOMID: id, IngestedAt: at, SourceFile: id.String() + ".cdx.json", SPDXVersion: "CycloneDX-1.5",
			DocumentName: docName, DocumentVersion: version, CreationDate: at, SHA256Hash: uuid.NewString(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	add(name+" 1.0.0", "1.0.0", now)
	add(name+" 1.1.0", "1.1.0", now.Add(time.Minute))
	// A version that is not the name's suffix, and a name that is only the
	// version, keep their document name.
	add(name+"-other 2.0.0", "3.0.0", now)
	add("9.9.9-"+name, "9.9.9-"+name, now)

	projects, err := c.QueryProjects(ctx, 1, 50, name, "", "")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, p := range projects.Data {
		got[p.ProjectName] = p.SBOMCount
	}
	want := map[string]uint64{name: 2, name + "-other 2.0.0": 1, "9.9.9-" + name: 1}
	if len(got) != len(want) {
		t.Fatalf("projects = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("project %q: %d SBOMs, want %d (all: %v)", k, got[k], v, got)
		}
	}

	detail, err := c.QueryProjectDetail(ctx, name)
	if err != nil || detail.SBOMCount != 2 {
		t.Fatalf("detail of %q: %+v, %v", name, detail, err)
	}

	search, err := c.QueryGlobalSearch(ctx, name, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range search.Projects {
		if p.ProjectName == name {
			found = p.SBOMCount == 2
		}
		if p.ProjectName == name+" 1.0.0" || p.ProjectName == name+" 1.1.0" {
			t.Errorf("global search lists a version as a project: %+v", p)
		}
	}
	if !found {
		t.Errorf("global search projects %+v lack %q with 2 SBOMs", search.Projects, name)
	}
}

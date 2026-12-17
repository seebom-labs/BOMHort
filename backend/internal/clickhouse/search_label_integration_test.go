package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestGlobalSearchProjectsUseProjectLabelIntegration checks that the
// projects facet of the global search names a labelled SBOM by its project
// label, as GET /api/v1/projects does, and not by its document name.
func TestGlobalSearchProjectsUseProjectLabelIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	suffix := uuid.NewString()
	label := "label-" + suffix
	docName := "docname-" + suffix + " 2.3.0"
	unlabelled := "unlabelled-" + suffix
	now := time.Now().UTC()
	for _, s := range []models.SBOM{
		{DocumentName: docName, DocumentVersion: "2.3.0", Project: label},
		{DocumentName: unlabelled},
	} {
		s.SBOMID, s.IngestedAt, s.CreationDate = uuid.New(), now, now
		s.SourceFile, s.SPDXVersion, s.SHA256Hash = s.SBOMID.String()+".cdx.json", "CycloneDX-1.5", uuid.NewString()
		if err := c.InsertSBOM(ctx, &s); err != nil {
			t.Fatal(err)
		}
	}

	projects, err := c.QueryProjects(ctx, 1, 10, label, "", "")
	if err != nil || len(projects.Data) != 1 || projects.Data[0].ProjectName != label {
		t.Fatalf("project list for %q: %+v, %v", label, projects, err)
	}

	byLabel, err := c.QueryGlobalSearch(ctx, label, 10)
	if err != nil {
		t.Fatal(err)
	}
	if byLabel.TotalProjects != 1 || len(byLabel.Projects) != 1 || byLabel.Projects[0].ProjectName != label || byLabel.Projects[0].SBOMCount != 1 {
		t.Errorf("search %q: total %d, projects %+v; want one project %q", label, byLabel.TotalProjects, byLabel.Projects, label)
	}

	// Searching for the document name still finds the project, under its
	// label rather than under a name the project list does not have.
	byDocName, err := c.QueryGlobalSearch(ctx, "docname-"+suffix, 10)
	if err != nil {
		t.Fatal(err)
	}
	if byDocName.TotalProjects != 1 || len(byDocName.Projects) != 1 || byDocName.Projects[0].ProjectName != label {
		t.Errorf("search by document name: total %d, projects %+v; want one project %q", byDocName.TotalProjects, byDocName.Projects, label)
	}

	// Rows without a label still resolve through their document name.
	byUnlabelled, err := c.QueryGlobalSearch(ctx, unlabelled, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(byUnlabelled.Projects) != 1 || byUnlabelled.Projects[0].ProjectName != unlabelled {
		t.Errorf("search %q: %+v", unlabelled, byUnlabelled.Projects)
	}
}

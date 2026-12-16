package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/extrafields"
	"github.com/seebom-labs/bomhort/backend/internal/sbom"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

const extraFieldsTestConfig = `{"fields":[{"name":"owner_contact","from":[
  {"cyclonedx":"metadata.component.properties","property":"bomhort:owner:contact"},
  {"cyclonedx":"metadata.properties","property":"bomhort:owner:contact"}
]},{"name":"tracker","from":[
  {"cyclonedx":"metadata.component.externalReferences","type":"issue-tracker"}
]}]}`

const extraFieldsTestBOM = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
  "metadata": {
    "properties": [{"name": "bomhort:owner:contact", "value": "platform@example.com"}],
    "component": {
      "type": "application", "bom-ref": "app", "name": "payments", "version": "1.0.0",
      "properties": [{"name": "bomhort:owner:contact", "value": "payments@example.com"}],
      "externalReferences": [{"type": "issue-tracker", "url": "https://example.test/issues"}]
    }
  },
  "components": [{"bom-ref": "lib", "name": "lib", "version": "1.0.0", "purl": "pkg:golang/example.com/lib@1.0.0"}]
}`

// The parsed document and the extracted fields end up on the same SBOM row,
// for either parser backend.
func TestApplyExtraFields_BothParserBackends(t *testing.T) {
	defer sbom.SetUseProtobom(false)
	cfg, err := extrafields.Parse([]byte(extraFieldsTestConfig))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"owner_contact": {"payments@example.com", "platform@example.com"},
		"tracker":       {"https://example.test/issues"},
	}

	for _, protobom := range []bool{false, true} {
		sbom.SetUseProtobom(protobom)
		res, err := sbom.Parse(bytes.NewReader([]byte(extraFieldsTestBOM)), "payments.cdx.json", "deadbeef", true)
		if err != nil {
			t.Fatalf("protobom=%v: parse: %v", protobom, err)
		}
		applyExtraFields(&res.SBOM, res.CycloneDXMetadata, cfg)
		if !reflect.DeepEqual(res.SBOM.ExtraFields, want) {
			t.Errorf("protobom=%v: ExtraFields = %#v, want %#v", protobom, res.SBOM.ExtraFields, want)
		}
	}
}

// failingOwnerStore fails the first duplicate-check query.
type failingOwnerStore struct {
	*fakePipelineSBOMStore
	err error
}

func (f failingOwnerStore) FindSBOMByHashOwner(context.Context, string, string, string, string, string, string, string, string) (*clickhouse.ImageSBOMRef, error) {
	return nil, f.err
}

func TestProcessSBOMJobChecksDuplicateBeforeExtracting(t *testing.T) {
	fields, err := extrafields.Parse([]byte(extraFieldsTestConfig))
	if err != nil {
		t.Fatal(err)
	}
	store := newFakePipelineSBOMStore()
	cfg := &config.Config{SkipOSV: true}
	open := func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(extraFieldsTestBOM)), nil }
	job := models.IngestionJob{JobID: uuid.New(), SourceFile: "payments.cdx.json", SHA256Hash: "deadbeef", JobType: models.JobTypeSBOM}
	if err := processSBOMJobWithStore(context.Background(), cfg, store, nil, nil, nil, nil, nil, nil, open, nil, fields, nil, job); err != nil {
		t.Fatalf("first ingest: %v", err)
	}

	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })
	job.JobID = uuid.New()
	if err := processSBOMJobWithStore(context.Background(), cfg, store, nil, nil, nil, nil, nil, nil, open, nil, fields, nil, job); err != nil {
		t.Fatalf("second ingest: %v", err)
	}
	if !strings.Contains(logs.String(), "already ingested") || strings.Contains(logs.String(), "Recognised extra fields") {
		t.Fatalf("duplicate was not skipped before extraction: %s", logs.String())
	}
	if store.insertSBOMCalls != 1 {
		t.Fatalf("InsertSBOM calls = %d, want 1", store.insertSBOMCalls)
	}
}

func TestProcessSBOMJobStopsWhenDuplicateCheckFails(t *testing.T) {
	failure := errors.New("database unavailable")
	store := failingOwnerStore{fakePipelineSBOMStore: newFakePipelineSBOMStore(), err: failure}
	open := func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(extraFieldsTestBOM)), nil }
	job := models.IngestionJob{JobID: uuid.New(), SourceFile: "payments.cdx.json", SHA256Hash: "deadbeef", JobType: models.JobTypeSBOM}
	err := processSBOMJobWithStore(context.Background(), &config.Config{SkipOSV: true}, store, nil, nil, nil, nil, nil, nil, open, nil, nil, nil, job)
	if !errors.Is(err, failure) {
		t.Fatalf("error = %v, want duplicate-check failure", err)
	}
	if store.insertSBOMCalls != 0 {
		t.Fatalf("InsertSBOM calls = %d, want 0", store.insertSBOMCalls)
	}
}

func TestApplyExtraFields_NoConfigLeavesRowUnchanged(t *testing.T) {
	res, err := sbom.Parse(bytes.NewReader([]byte(extraFieldsTestBOM)), "payments.cdx.json", "deadbeef", false)
	if err != nil {
		t.Fatal(err)
	}
	applyExtraFields(&res.SBOM, res.CycloneDXMetadata, nil)
	if res.SBOM.ExtraFields != nil {
		t.Fatalf("ExtraFields = %#v, want nil without config", res.SBOM.ExtraFields)
	}
}

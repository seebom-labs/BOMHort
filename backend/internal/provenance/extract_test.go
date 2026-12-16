package provenance

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExtract_WaybillFixtures(t *testing.T) {
	k8sWant := map[string]string{
		"k8s_cluster":       "prod-eu-1",
		"k8s_namespace":     "payments",
		"k8s_workload_kind": "Deployment",
		"k8s_workload_name": "checkout-api",
		"k8s_workload_uid":  "11111111-2222-3333-4444-555555555555",
	}

	files := []struct {
		name      string
		wantImage string
	}{
		{name: "waybill_alpine_cdx_1_6.cdx.json"},
		{name: "waybill_alpine_spdx_2_3.spdx.json"},
		{
			name:      "waybill_alpine_spdx_3_0_1.spdx.json",
			wantImage: "alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc",
		},
	}

	for _, tc := range files {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "sbom", "testdata", tc.name))
			if err != nil {
				t.Fatalf("read %s: %v", tc.name, err)
			}
			got := Extract(raw)

			wantLen := len(k8sWant)
			if tc.wantImage != "" {
				wantLen++
				if got["image"] != tc.wantImage {
					t.Errorf("%s: got[image] = %q, want %q", tc.name, got["image"], tc.wantImage)
				}
			}
			if len(got) != wantLen {
				t.Errorf("%s: len(got) = %d (%v), want %d", tc.name, len(got), got, wantLen)
			}
			for k, v := range k8sWant {
				if got[k] != v {
					t.Errorf("%s: got[%q] = %q, want %q", tc.name, k, got[k], v)
				}
			}
		})
	}
}

func TestExtract_CycloneDXVariants(t *testing.T) {
	// Plain k8s_* and image properties, trimming, non-string value skipped,
	// unknown keys ignored, and later waybill:identifiers overriding earlier value.
	doc := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"metadata": {
			"properties": [
				{"name": "k8s_cluster", "value": "  old-cluster  "},
				{"name": "image", "value": " ghcr.io/org/app:1.0 "},
				{"name": "k8s_namespace", "value": 12345},
				{"name": "k8s_unknown", "value": "should-ignore"},
				{"name": "k8s_", "value": "should-ignore"},
				{"name": "waybill:identifiers", "value": "[{\"scheme\":\"k8s_namespace\",\"value\":999},{\"scheme\":\"k8s_cluster\",\"value\":\"prod-1\"},{\"scheme\":\"other\",\"value\":\"ignored\"}]"}
			]
		}
	}`)

	got := Extract(doc)
	if len(got) != 2 {
		t.Fatalf("len(got) = %d (%v), want 2", len(got), got)
	}
	if got["k8s_cluster"] != "prod-1" {
		t.Errorf("k8s_cluster = %q, want prod-1", got["k8s_cluster"])
	}
	if got["image"] != "ghcr.io/org/app:1.0" {
		t.Errorf("image = %q, want ghcr.io/org/app:1.0", got["image"])
	}
}

func TestExtract_SPDX23VariantsAndInToto(t *testing.T) {
	// Wrapped in an in-toto envelope; tests key=value annotations,
	// non-waybill JSON envelope ignored, and unknown keys ignored.
	doc := []byte(`{
		"predicateType": "https://spdx.dev/Document",
		"predicate": {
			"spdxVersion": "SPDX-2.3",
			"annotations": [
				{"comment": "k8s_cluster = prod-2 "},
				{"comment": "image=nginx:1.27"},
				{"comment": "not_allowed=foo"},
				{"comment": "{\"schema\":\"waybill-annotation/v1\",\"field\":\"other\",\"value\":[{\"scheme\":\"k8s_namespace\",\"value\":\"bad\"}]}"}
			]
		}
	}`)

	got := Extract(doc)
	if len(got) != 2 {
		t.Fatalf("len(got) = %d (%v), want 2", len(got), got)
	}
	if got["k8s_cluster"] != "prod-2" {
		t.Errorf("k8s_cluster = %q, want prod-2", got["k8s_cluster"])
	}
	if got["image"] != "nginx:1.27" {
		t.Errorf("image = %q, want nginx:1.27", got["image"])
	}
}

func TestExtract_SPDX3IgnoresPackageIdentifiersAndNonOther(t *testing.T) {
	doc := []byte(`{
		"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
		"@graph": [
			{
				"type": "SpdxDocument",
				"externalIdentifier": [
					{"externalIdentifierType": "other", "identifier": " doc-cluster ", "comment": "original-scheme: k8s_cluster"},
					{"externalIdentifierType": "purl", "identifier": "pkg:npm/a@1", "comment": "original-scheme: image"}
				]
			},
			{
				"type": "software_Package",
				"externalIdentifier": [
					{"externalIdentifierType": "other", "identifier": "dep-cluster", "comment": "original-scheme: k8s_cluster"},
					{"externalIdentifierType": "other", "identifier": "dep-image", "comment": "original-scheme: image"}
				]
			}
		]
	}`)

	got := Extract(doc)
	if len(got) != 1 || got["k8s_cluster"] != "doc-cluster" {
		t.Fatalf("got = %v, want only k8s_cluster=doc-cluster", got)
	}
}

func TestExtract_InvalidAndEmpty(t *testing.T) {
	if got := Extract([]byte("not json")); len(got) != 0 {
		t.Errorf("expected empty map for invalid JSON, got %v", got)
	}
	if got := Extract([]byte(`{}`)); len(got) != 0 {
		t.Errorf("expected empty map for empty JSON, got %v", got)
	}
}

package export

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func pkgs(rows ...[3]string) *models.SBOMPackages {
	p := &models.SBOMPackages{IngestedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	for _, r := range rows {
		p.PackageSPDXIDs = append(p.PackageSPDXIDs, r[0])
		p.PackageLicenses = append(p.PackageLicenses, r[1])
		p.PackageLicenseSources = append(p.PackageLicenseSources, r[2])
	}
	return p
}

func enrich(t *testing.T, raw []byte, p *models.SBOMPackages, wantN int) map[string]any {
	t.Helper()
	out, n := EnrichLicenses(raw, p)
	if n != wantN {
		t.Fatalf("EnrichLicenses filled %d, want %d", n, wantN)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// The waybill fixture has per-package annotations, which protobom drops.
func TestEnrichLicenses_SPDXKeepsOriginalFields(t *testing.T) {
	raw, err := os.ReadFile("../sbom/testdata/waybill_alpine_spdx_2_3.spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	var before map[string]any
	_ = json.Unmarshal(raw, &before)
	doc := enrich(t, raw, pkgs(
		[3]string{"SPDXRef-Package-EZU4IY52ZOPYBLEF", "MIT", "github"},
		[3]string{"SPDXRef-Package-Q4Z7YCZLD5L3J7F7", "Apache-2.0", "github"}, // SBOM concludes GPL-2.0-only
		[3]string{"SPDXRef-Package-JYCZZGYN6GRQGK33", "BSD-3-Clause", "declared+normalized"},
	), 1)

	for i, item := range doc["packages"].([]any) {
		pkg, orig := item.(map[string]any), before["packages"].([]any)[i].(map[string]any)
		gotNotes, _ := pkg["annotations"].([]any)
		origNotes, _ := orig["annotations"].([]any)
		if pkg["SPDXID"] != "SPDXRef-Package-EZU4IY52ZOPYBLEF" {
			if pkg["licenseConcluded"] != orig["licenseConcluded"] || len(gotNotes) != len(origNotes) {
				t.Errorf("%s changed: %v", pkg["SPDXID"], pkg["licenseConcluded"])
			}
			continue
		}
		if pkg["licenseConcluded"] != "MIT" || pkg["licenseDeclared"] != "NOASSERTION" || len(gotNotes) != len(origNotes)+1 {
			t.Fatalf("filled package = %v / %v, %d annotations", pkg["licenseConcluded"], pkg["licenseDeclared"], len(gotNotes))
		}
		want := map[string]any{"annotationDate": "2026-12-01T10:00:00Z", "annotationType": "OTHER", "annotator": "Tool: BOMHort", "comment": "licenseConcluded resolved by BOMHort (source: github)"}
		if got := gotNotes[len(gotNotes)-1]; !reflect.DeepEqual(got, want) {
			t.Errorf("annotation = %v", got)
		}
	}
}

func TestEnrichLicenses_CycloneDX(t *testing.T) {
	const bom = `{"bomFormat":"CycloneDX","specVersion":%q,
		"metadata":{"component":{"bom-ref":"root","components":[{"bom-ref":"inner"}]}},
		"components":[
			{"bom-ref":"a","properties":[{"name":"x","value":"1"}],"components":[{"bom-ref":"nested"}]},
			{"bom-ref":"b","licenses":[{"license":{"id":"MIT"}}]},
			{"name":"no-ref"}]}`
	p := pkgs([3]string{"a", "MIT OR Apache-2.0", "npm+latest"}, [3]string{"nested", "ISC", "npm"},
		[3]string{"inner", "MIT", "github"}, [3]string{"b", "GPL-3.0-only", "github"}, [3]string{"", "MIT", "github"})

	for spec, ack := range map[string]bool{"1.5": false, "1.6": true} {
		doc := enrich(t, []byte(fmt.Sprintf(bom, spec)), p, 3)
		comps := doc["components"].([]any)
		a := comps[0].(map[string]any)
		lic := a["licenses"].([]any)[0].(map[string]any)
		if lic["expression"] != "MIT OR Apache-2.0" || (lic["acknowledgement"] == "concluded") != ack {
			t.Errorf("%s: a licenses = %v", spec, lic)
		}
		if props := a["properties"].([]any); len(props) != 2 || props[1].(map[string]any)["value"] != "npm+latest" {
			t.Errorf("%s: a properties = %v", spec, props)
		}
		if b := comps[1].(map[string]any); len(b["licenses"].([]any)) != 1 || b["properties"] != nil {
			t.Errorf("%s: b was changed: %v", spec, b)
		}
	}
}

func TestEnrichLicenses_Unchanged(t *testing.T) {
	spdx := []byte(`{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"p","licenseConcluded":"NONE"}]}`)
	intoto := []byte(`{"_type":"https://in-toto.io/Statement/v1","predicate":{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"p"}]}}`)
	for name, tc := range map[string]struct {
		raw []byte
		p   *models.SBOMPackages
	}{
		"nothing resolved":    {spdx, pkgs([3]string{"p", "NOASSERTION", "unresolved"})},
		"license is NONE":     {spdx, pkgs([3]string{"p", "MIT", "github"})},
		"in-toto not patched": {intoto, pkgs([3]string{"p", "MIT", "github"})},
		"not JSON":            {[]byte("SPDXVersion: SPDX-2.3"), pkgs([3]string{"p", "MIT", "github"})},
	} {
		out, n := EnrichLicenses(tc.raw, tc.p)
		if n != 0 || string(out) != string(tc.raw) {
			t.Errorf("%s: got %d, %s", name, n, out)
		}
	}
}

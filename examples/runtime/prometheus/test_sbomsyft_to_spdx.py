import json
import unittest

from sbomsyft_to_spdx import ROOT_ID, convert


class SBOMSyftToSPDXTest(unittest.TestCase):
    def setUp(self):
        self.image = "quay.io/prometheus/prometheus@sha256:" + "b" * 64
        self.syft = {
            "descriptor": {"version": "1.42.3"},
            "artifacts": [
                {"name": "github.com/prometheus/common", "version": "v0.67.4", "purl": "pkg:golang/github.com/prometheus/common@v0.67.4",
                 "cpes": [{"cpe": "cpe:2.3:a:prometheus:common:v0.67.4:*:*:*:*:*:*:*"}],
                 "locations": [{"path": "/bin/prometheus"}, {"path": "/bin/promtool"}]},
                {"name": "busybox", "version": "1.36.1", "purl": "pkg:generic/busybox@1.36.1", "locations": [{"path": "/bin/busybox"}]},
                {"name": "unlocated", "version": "1.0.0"},
            ],
        }

    def test_root_names_the_image_digest(self):
        doc = convert(self.syft, self.image, "2026-12-18T00:00:00Z")
        self.assertEqual(doc["documentDescribes"], [ROOT_ID])
        self.assertEqual(doc["packages"][0]["name"], self.image)
        self.assertEqual(doc["packages"][0]["versionInfo"], "sha256:" + "b" * 64)
        describes = [r for r in doc["relationships"] if r["relationshipType"] == "DESCRIBES"]
        self.assertEqual(describes, [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": ROOT_ID}])

    def test_every_location_becomes_an_occurrence(self):
        doc = convert(self.syft, self.image, "2026-12-18T00:00:00Z")
        common = doc["packages"][1]
        note = json.loads(common["annotations"][0]["comment"])
        self.assertEqual(note["field"], "evidence.occurrences")
        self.assertEqual(note["value"], [{"location": "/bin/prometheus"}, {"location": "/bin/promtool"}])
        refs = {r["referenceType"]: r["referenceLocator"] for r in common["externalRefs"]}
        self.assertEqual(refs["purl"], "pkg:golang/github.com/prometheus/common@v0.67.4")
        self.assertEqual(refs["cpe23Type"], "cpe:2.3:a:prometheus:common:v0.67.4:*:*:*:*:*:*:*")

    def test_a_package_without_location_keeps_no_annotation(self):
        doc = convert(self.syft, self.image, "2026-12-18T00:00:00Z")
        self.assertNotIn("annotations", doc["packages"][3])
        self.assertEqual(len(doc["packages"]), 4)

    def test_an_image_without_digest_is_refused(self):
        with self.assertRaises(ValueError):
            convert(self.syft, "quay.io/prometheus/prometheus:v3.17.0", "2026-12-18T00:00:00Z")


if __name__ == "__main__":
    unittest.main()

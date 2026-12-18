import argparse
import json
from datetime import datetime, timezone

ROOT_ID = "SPDXRef-Image"
TOOL = "Tool: sbomsyft-to-spdx"


def annotation(field, value, created):
    return {
        "annotationType": "OTHER",
        "annotator": TOOL,
        "annotationDate": created,
        "comment": json.dumps({"field": field, "value": value}, separators=(",", ":")),
    }


def contained_files(syft):
    paths = {f["id"]: (f.get("location") or {}).get("path") for f in syft.get("files") or [] if f.get("id")}
    owned = {}
    for rel in syft.get("artifactRelationships") or []:
        if rel.get("type") == "contains" and paths.get(rel.get("child")):
            owned.setdefault(rel.get("parent"), set()).add(paths[rel["child"]])
    return owned


def package(index, artifact, created, owned=None):
    refs = []
    if artifact.get("purl"):
        refs.append({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": artifact["purl"]})
    for cpe in artifact.get("cpes") or []:
        value = cpe.get("cpe") if isinstance(cpe, dict) else cpe
        if value:
            refs.append({"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": value})
    paths = {loc["path"] for loc in artifact.get("locations") or [] if loc.get("path")}
    metadata = artifact.get("metadata") or {}
    paths |= {f["path"] for f in metadata.get("files") or [] if isinstance(f, dict) and f.get("path")}
    paths |= (owned or {}).get(artifact.get("id"), set())
    paths = sorted(paths)
    entry = {
        "SPDXID": "SPDXRef-Package-%d" % index,
        "name": artifact["name"],
        "versionInfo": artifact.get("version") or "NOASSERTION",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "externalRefs": refs,
    }
    if paths:
        entry["annotations"] = [annotation("evidence.occurrences", [{"location": p} for p in paths], created)]
    return entry


def convert(syft, image, created):
    if "@sha256:" not in image:
        raise ValueError("image must be a reference with a sha256 digest: %s" % image)
    digest = image.rsplit("@", 1)[1]
    packages = [{
        "SPDXID": ROOT_ID,
        "name": image,
        "versionInfo": digest,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "primaryPackagePurpose": "CONTAINER",
    }]
    owned = contained_files(syft)
    packages += [package(i, a, created, owned) for i, a in enumerate(syft.get("artifacts") or [])]
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": ROOT_ID}]
    relationships += [{"spdxElementId": ROOT_ID, "relationshipType": "CONTAINS", "relatedSpdxElement": p["SPDXID"]} for p in packages[1:]]
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": image,
        "documentNamespace": "https://github.com/entlein/BOMHort/examples/runtime/sbomsyft/" + digest.replace(":", "-"),
        "creationInfo": {"created": created, "creators": [TOOL, "Tool: syft-" + str((syft.get("descriptor") or {}).get("version", "unknown"))]},
        "documentDescribes": [ROOT_ID],
        "packages": packages,
        "relationships": relationships,
    }


def main():
    parser = argparse.ArgumentParser(description="Write the SBOMSyft document bob-daemon generated for one image as SPDX JSON with per-package file locations")
    parser.add_argument("--syft", required=True, help="the spec.syft document of the SBOMSyft object")
    parser.add_argument("--image", required=True, help="image reference with digest, as in the RuntimeProfile's spec.imageID")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    with open(args.syft, encoding="utf-8") as f:
        syft = json.load(f)
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    document = convert(syft, args.image, created)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(document, f)
    located = sum(1 for p in document["packages"][1:] if p.get("annotations"))
    print("%d packages, %d with image file locations" % (len(document["packages"]) - 1, located))


if __name__ == "__main__":
    main()

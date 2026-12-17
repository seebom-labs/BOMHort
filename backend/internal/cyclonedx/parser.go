// Package cyclonedx provides a lightweight CycloneDX JSON parser.
// It extracts the same data as the SPDX parser (packages, PURLs, licenses, relationships)
// and maps it to the shared models for ClickHouse insertion.
package cyclonedx

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	json "github.com/goccy/go-json"
	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
	"github.com/seebom-labs/bomhort/backend/internal/imageid"
	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/internal/sbomname"
	"github.com/seebom-labs/bomhort/backend/internal/sourcerepo"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// ParseResult contains the extracted data from a CycloneDX document.
type ParseResult struct {
	SBOM                models.SBOM
	Packages            models.SBOMPackages
	CryptoEvidence      cbom.Evidence
	NeedsCryptoAnalysis bool
}

// CDXDocument represents the top-level structure of a CycloneDX JSON BOM.
type CDXDocument struct {
	BomFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     CDXMetadata     `json:"metadata"`
	Components   []CDXComponent  `json:"components"`
	Services     json.RawMessage `json:"services"`
	Dependencies []CDXDependency `json:"dependencies"`
}

// CDXMetadata holds BOM metadata.
type CDXMetadata struct {
	Timestamp string        `json:"timestamp"`
	Tools     CDXTools      `json:"tools"`
	Component *CDXComponent `json:"component"`
	// Manufacturer (1.6) / Manufacture (1.5, deprecated spelling) and
	// Supplier name who makes and who ships the product; used as a parent
	// grouping signal for vendor SBOMs (internal/projectgroup).
	Manufacturer *CDXOrganization `json:"manufacturer"`
	Manufacture  *CDXOrganization `json:"manufacture"`
	Supplier     *CDXOrganization `json:"supplier"`
}

// CDXOrganization is an organizational entity (manufacturer, supplier).
type CDXOrganization struct {
	Name string `json:"name"`
}

// UnmarshalJSON accepts the spec's object ({"name": …}) and, leniently, a bare
// string. Any other shape yields no name instead of an error: these fields
// were added only as grouping signals, and a document that parsed before
// must not start failing because a generator put something odd here.
func (o *CDXOrganization) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		o.Name = s
		return nil
	}
	var obj struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(b, &obj); err == nil {
		o.Name = obj.Name
	}
	return nil
}

// CDXTool represents a tool entry in metadata.
type CDXTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
	service bool
}

// CDXTools decodes metadata.tools in both CycloneDX forms: the legacy array of
// tools (<= 1.4, deprecated in 1.5) and the 1.5+ object form containing
// components and services arrays.
type CDXTools []CDXTool

type cdxToolComponent struct {
	Vendor       string            `json:"vendor"`
	Manufacturer *CDXOrganization  `json:"manufacturer"`
	Manufacture  *CDXOrganization  `json:"manufacture"`
	Supplier     *CDXOrganization  `json:"supplier"`
	Publisher    string            `json:"publisher"`
	Author       string            `json:"author"`
	Authors      []CDXOrganization `json:"authors"`
	Group        string            `json:"group"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
}

type cdxToolService struct {
	Provider *CDXOrganization `json:"provider"`
	Group    string           `json:"group"`
	Name     string           `json:"name"`
	Version  string           `json:"version"`
}

type cdxToolsObject struct {
	Components []cdxToolComponent `json:"components"`
	Services   []cdxToolService   `json:"services"`
}

// UnmarshalJSON accepts both the legacy array form ([{"vendor", "name", "version"}])
// and the CycloneDX 1.5+ object form ({"components": [...], "services": [...]}).
func (t *CDXTools) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*t = nil
		return nil
	}

	if trimmed[0] == '[' {
		var legacy []CDXTool
		if err := json.Unmarshal(trimmed, &legacy); err != nil {
			return err
		}
		*t = legacy
		return nil
	}

	var obj cdxToolsObject
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}

	out := make([]CDXTool, 0, len(obj.Components)+len(obj.Services))
	for _, c := range obj.Components {
		out = append(out, CDXTool{
			Vendor:  toolComponentVendor(c),
			Name:    c.Name,
			Version: c.Version,
		})
	}
	for _, s := range obj.Services {
		out = append(out, CDXTool{
			Vendor:  toolServiceVendor(s),
			Name:    s.Name,
			service: true,
			Version: s.Version,
		})
	}
	*t = out
	return nil
}

func orgName(o *CDXOrganization) string {
	if o == nil {
		return ""
	}
	return o.Name
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func toolComponentVendor(c cdxToolComponent) string {
	if v := firstNonEmpty(
		c.Vendor,
		orgName(c.Manufacturer),
		orgName(c.Manufacture),
		orgName(c.Supplier),
		c.Publisher,
		c.Author,
	); v != "" {
		return v
	}
	for i := range c.Authors {
		if s := strings.TrimSpace(c.Authors[i].Name); s != "" {
			return s
		}
	}
	return strings.TrimSpace(c.Group)
}

func toolServiceVendor(s cdxToolService) string {
	return firstNonEmpty(orgName(s.Provider), s.Group)
}

func formatTools(tools []CDXTool) []string {
	var out []string
	for _, t := range tools {
		var parts []string
		for _, p := range []string{t.Vendor, t.Name, t.Version} {
			if s := strings.TrimSpace(p); s != "" {
				parts = append(parts, s)
			}
		}
		if len(parts) == 0 {
			continue
		}
		out = append(out, "Tool: "+strings.Join(parts, " "))
	}
	return out
}

// ExtractTools decodes metadata.tools from a CycloneDX JSON document and
// formats them as "Tool: ..." strings. Returns nil when the input is not valid
// CycloneDX JSON (for example XML parsed via protobom) or declares no tools.
func ExtractTools(data []byte) []string {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	var doc struct {
		BomFormat string `json:"bomFormat"`
		Metadata  struct {
			Tools CDXTools `json:"tools"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(trimmed, &doc); err != nil || doc.BomFormat != "CycloneDX" {
		return nil
	}
	return formatTools(doc.Metadata.Tools)
}

// CDXComponent represents a single component in the BOM.
type CDXComponent struct {
	Type               string                 `json:"type"`
	Description        json.RawMessage        `json:"description"`
	CryptoProperties   *cbom.CryptoProperties `json:"cryptoProperties"`
	Properties         json.RawMessage        `json:"properties"`
	Components         []CDXComponent         `json:"components"`
	BomRef             string                 `json:"bom-ref"`
	Name               string                 `json:"name"`
	Version            string                 `json:"version"`
	PURL               string                 `json:"purl"`
	Licenses           []CDXLicense           `json:"licenses"`
	ExternalReferences []CDXExternalReference `json:"externalReferences"`
	Pedigree           *CDXPedigree           `json:"pedigree"`
	Supplier           *CDXOrganization       `json:"supplier"`
	Manufacturer       *CDXOrganization       `json:"manufacturer"`
}

type cdxService struct {
	BomRef   string       `json:"bom-ref"`
	Services []cdxService `json:"services"`
}

// CDXExternalReference is a typed link attached to a component; type "vcs"
// names the source repository (#332).
type CDXExternalReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// CDXPedigree captures component ancestry; commits[0].uid is the commit the
// component was built from (#332).
type CDXPedigree struct {
	Commits []CDXCommit `json:"commits"`
}

// CDXCommit is a single commit reference inside a pedigree.
type CDXCommit struct {
	UID string `json:"uid"`
}

// CDXLicense represents a license entry (can be expression or structured).
type CDXLicense struct {
	License    *CDXLicenseID `json:"license,omitempty"`
	Expression string        `json:"expression,omitempty"`
}

// CDXLicenseID holds a specific license identifier.
type CDXLicenseID struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// CDXDependency represents a dependency relationship.
type CDXDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
	Provides  []string `json:"provides"`
}

// Parse decodes a CycloneDX JSON document and extracts models for ClickHouse.
func Parse(data []byte, sourceFile, sha256Hash string) (*ParseResult, error) {
	var doc CDXDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("failed to decode CycloneDX JSON: %w", err)
	}

	if doc.BomFormat != "CycloneDX" {
		return nil, fmt.Errorf("not a CycloneDX document (bomFormat=%q)", doc.BomFormat)
	}

	sbomID := uuid.NewSHA1(uuid.NameSpaceDNS, []byte(sha256Hash))
	now := time.Now()

	// Parse creation timestamp.
	creationDate, err := time.Parse(time.RFC3339, doc.Metadata.Timestamp)
	if err != nil {
		creationDate = now
	}

	// Extract tools.
	tools := formatTools(doc.Metadata.Tools)

	// Keep meaningful component names; resolve unusable ones before a version
	// suffix can disguise a temporary/empty name as a meaningful document name.
	docName := ""
	if doc.Metadata.Component != nil {
		docName = doc.Metadata.Component.Name
		if !sbomname.NeedsFallback(docName) && doc.Metadata.Component.Version != "" {
			docName += " " + doc.Metadata.Component.Version
		}
	}
	docName, err = sbomname.Resolve(data, docName, sourceFile)
	if err != nil {
		return nil, err
	}

	sbom := models.SBOM{
		IngestedAt:        now,
		SBOMID:            sbomID,
		SourceFile:        sourceFile,
		SPDXVersion:       "CycloneDX-" + doc.SpecVersion,
		DocumentName:      docName,
		DocumentNamespace: doc.SerialNumber,
		SHA256Hash:        sha256Hash,
		CreationDate:      creationDate,
		CreatorTools:      tools,
	}
	sbom.SourceRepo, sbom.SourceRef = extractSourceRepo(&doc)
	sbom.RootPURL, sbom.Supplier = extractGroupingSignals(&doc)
	sbom.ImageRef, sbom.ImageDigest = imageid.FromPURL(sbom.RootPURL)
	// The version of the product the BOM describes; document_name may carry it
	// as a display suffix (above), document_version is the raw attribute.
	if doc.Metadata.Component != nil {
		sbom.DocumentVersion = doc.Metadata.Component.Version
	}

	// Build parallel arrays from components.
	bomRefToIndex := make(map[string]uint32, len(doc.Components))

	var (
		spdxIDs             []string
		names               []string
		versions            []string
		purls               []string
		licenses            []string
		cryptoRefs          []string
		needsCryptoAnalysis bool
	)
	fileRefs := make(map[string]bool)

	var addComponent func(CDXComponent)
	addComponent = func(comp CDXComponent) {
		if comp.Type == "cryptographic-asset" || (comp.Type == "application" && len(comp.Properties) != 0) {
			needsCryptoAnalysis = true
		}
		switch comp.Type {
		case "file":
			// Files are not packages. Syft lists every file it catalogued in an
			// image as a component of type "file"; as packages they would have no
			// PURL and an unknown license (#662). Edges to them are dropped below
			// because their bom-ref never gets an index.
			// shortcut: a package reached only through a file gets depth unknown,
			// revisit if a scanner emits packages below files.
			if comp.BomRef != "" {
				fileRefs[comp.BomRef] = true
			}
		case "cryptographic-asset":
			cryptoRefs = append(cryptoRefs, comp.BomRef)
		default:
			idx := uint32(len(names))
			if comp.BomRef != "" {
				bomRefToIndex[comp.BomRef] = idx
			}
			spdxIDs = append(spdxIDs, comp.BomRef)
			names = append(names, comp.Name)
			versions = append(versions, comp.Version)
			purls = append(purls, comp.PURL)
			licenses = append(licenses, extractLicense(comp.Licenses))
		}
		for _, child := range comp.Components {
			addComponent(child)
		}
	}
	for _, comp := range doc.Components {
		addComponent(comp)
	}
	if doc.Metadata.Component != nil {
		root := doc.Metadata.Component
		if root.Type == "cryptographic-asset" || (root.Type == "application" && len(root.Properties) != 0) {
			needsCryptoAnalysis = true
		}
		for _, comp := range doc.Metadata.Component.Components {
			addComponent(comp)
		}
	}

	hasCrypto := len(cryptoRefs) > 0 || (doc.Metadata.Component != nil && doc.Metadata.Component.Type == "cryptographic-asset")
	var refCounts map[string]int
	var serviceRefs []string
	if hasCrypto {
		refCounts = make(map[string]int)
		for _, refs := range [][]string{spdxIDs, cryptoRefs} {
			for _, ref := range refs {
				if ref != "" {
					refCounts[ref]++
				}
			}
		}
	}
	if hasCrypto && len(doc.Services) > 0 {
		var services []cdxService
		if err := json.Unmarshal(doc.Services, &services); err != nil {
			return nil, fmt.Errorf("parse CycloneDX services: %w", err)
		}
		var addServices func([]cdxService)
		addServices = func(services []cdxService) {
			for _, service := range services {
				if service.BomRef != "" {
					serviceRefs = append(serviceRefs, service.BomRef)
					refCounts[service.BomRef]++
				}
				addServices(service.Services)
			}
		}
		addServices(services)
	}

	// Build relationship arrays from dependencies.
	var (
		relSources []uint32
		relTargets []uint32
		relTypes   []string
	)

	// The product itself lives in metadata.component, outside the component
	// array, so its dependsOn entry has no source index. Its targets are the
	// direct dependencies; remember them as depth-1 seeds for the depth walk.
	rootRef := ""
	if doc.Metadata.Component != nil {
		rootRef = doc.Metadata.Component.BomRef
	}
	if hasCrypto {
		// A repeated software root is a common representation of the product.
		// A root colliding with crypto or a service is not identifiable.
		for _, ref := range append(cryptoRefs, serviceRefs...) {
			if ref != "" && ref == rootRef {
				refCounts[ref]++
			}
		}
		if doc.Metadata.Component != nil && doc.Metadata.Component.Type == "cryptographic-asset" && rootRef != "" && refCounts[rootRef] == 1 {
			refCounts[rootRef]++
		}
		for ref, count := range refCounts {
			if count > 1 {
				delete(bomRefToIndex, ref)
			}
		}
	}
	var directIndices []uint32

	for _, dep := range doc.Dependencies {
		if hasCrypto && refCounts[dep.Ref] > 1 {
			continue
		}
		if rootRef != "" && dep.Ref == rootRef {
			if _, inArray := bomRefToIndex[rootRef]; !inArray {
				for _, targets := range [][]string{dep.DependsOn, dep.Provides} {
					for _, target := range targets {
						if tgtIdx, ok := bomRefToIndex[target]; ok {
							directIndices = append(directIndices, tgtIdx)
						}
					}
				}
				continue
			}
		}
		srcIdx, srcOK := bomRefToIndex[dep.Ref]
		if !srcOK {
			continue
		}
		for _, relationship := range []struct {
			targets []string
			kind    string
		}{{dep.DependsOn, "DEPENDS_ON"}, {dep.Provides, "PROVIDES"}} {
			for _, target := range relationship.targets {
				tgtIdx, tgtOK := bomRefToIndex[target]
				if tgtOK {
					relSources = append(relSources, srcIdx)
					relTargets = append(relTargets, tgtIdx)
					relTypes = append(relTypes, relationship.kind)
				}
			}
		}
	}

	packages := models.SBOMPackages{
		IngestedAt:       now,
		SBOMID:           sbomID,
		SourceFile:       sourceFile,
		PackageSPDXIDs:   spdxIDs,
		PackageNames:     names,
		PackageVersions:  versions,
		PackagePURLs:     purls,
		PackageLicenses:  licenses,
		RelSourceIndices: relSources,
		RelTargetIndices: relTargets,
		RelTypes:         relTypes,
		DirectIndices:    directIndices,
	}

	if hasCrypto {
		// Traverse crypto nodes for depth, but never store them as software.
		fullRefs := make(map[string]uint32, len(bomRefToIndex)+len(cryptoRefs)+1)
		for ref, idx := range bomRefToIndex {
			fullRefs[ref] = idx
		}
		n := len(names)
		for _, ref := range append(cryptoRefs, serviceRefs...) {
			if ref != "" && refCounts[ref] == 1 {
				fullRefs[ref] = uint32(n)
			}
			n++
		}
		var roots []uint32
		rootHasDependency := false
		for _, dep := range doc.Dependencies {
			if dep.Ref == rootRef && rootRef != "" {
				rootHasDependency = true
				break
			}
		}
		if rootRef != "" && rootHasDependency && refCounts[rootRef] <= 1 {
			root, ok := fullRefs[rootRef]
			if !ok {
				root = uint32(n)
				fullRefs[rootRef] = root
				n++
			}
			roots = append(roots, root)
		}
		var sources, targets []uint32
		var types []string
		unresolvedSource := false
		for _, dep := range doc.Dependencies {
			src, ok := fullRefs[dep.Ref]
			if !ok {
				// A skipped file is declared, so it does not block root inference.
				if !fileRefs[dep.Ref] {
					unresolvedSource = true
				}
				continue
			}
			for _, relationship := range []struct {
				targets []string
				kind    string
			}{{dep.DependsOn, "DEPENDS_ON"}, {dep.Provides, "PROVIDES"}} {
				for _, ref := range relationship.targets {
					if tgt, ok := fullRefs[ref]; ok {
						sources = append(sources, src)
						targets = append(targets, tgt)
						types = append(types, relationship.kind)
					}
				}
			}
		}
		if len(roots) == 0 && (unresolvedSource || hasDuplicateRefs(refCounts)) {
			// Suppress the inferred-root fallback when identities are ambiguous.
			roots = append(roots, uint32(n))
			n++
		}
		packages.PackageDepths = depgraph.Compute(n, sources, targets, types, roots, nil)[:len(names)]
	}

	var description string
	if doc.Metadata.Component != nil {
		_ = json.Unmarshal(doc.Metadata.Component.Description, &description)
	}
	var evidenceTools []string
	for _, tool := range doc.Metadata.Tools {
		if !tool.service {
			evidenceTools = append(evidenceTools, tool.Name)
		}
	}
	return &ParseResult{
		SBOM: sbom, Packages: packages, NeedsCryptoAnalysis: needsCryptoAnalysis,
		CryptoEvidence: cbom.Evidence{Source: cbom.SourceEvidence(doc.Metadata.Timestamp, description, evidenceTools), Endpoints: []cbom.Endpoint{}},
	}, nil
}

func hasDuplicateRefs(counts map[string]int) bool {
	for _, count := range counts {
		if count > 1 {
			return true
		}
	}
	return false
}

// extractLicense extracts the best license string from CycloneDX license entries.
// When multiple license entries are present, compound expressions (such as "A OR B")
// are parenthesized to preserve operator precedence in SPDX expressions, where AND
// binds tighter than OR.
//
// CycloneDX defines license.name as free text. Joined with other entries, a name
// that cannot be an expression leaf ("REGCOMP," or "Public Domain") would make
// the whole expression unparseable and its category "unknown", hiding the
// copyleft entries next to it (#743). In that case only, the name goes through
// license.Recover, so it becomes a LicenseRef (unapproved) and the other entries
// still decide the category. A recognised name is left for the worker's
// normalisation step, a single entry is returned as declared, and ids,
// expressions and names Recover has nothing to say about (a URL, a "no license"
// marker) are never touched.
func extractLicense(lics []CDXLicense) string {
	if len(lics) == 0 {
		return "NOASSERTION"
	}

	type entry struct {
		text   string
		isName bool
	}
	var entries []entry
	for _, l := range lics {
		var e entry
		if l.Expression != "" {
			e.text = strings.TrimSpace(l.Expression)
		} else if l.License != nil {
			if l.License.ID != "" {
				e.text = strings.TrimSpace(l.License.ID)
			} else if l.License.Name != "" {
				e.text = strings.TrimSpace(l.License.Name)
				e.isName = true
			}
		}
		if e.text != "" {
			entries = append(entries, e)
		}
	}

	if len(entries) == 0 {
		return "NOASSERTION"
	}
	if len(entries) == 1 {
		return entries[0].text
	}

	var parts []string
	for _, e := range entries {
		text := e.text
		if e.isName && !license.ParsesAsExpression(license.Normalize(text)) {
			// A name that parses on its own once normalised ("MIT,
			// GPL-2.0-only") is left to the expression parser. Anything
			// else is free text that would make the joined expression
			// unparseable. Recover yields "" for a URL or a "no license"
			// marker; those keep their declared text.
			if rec := license.Recover(text); rec != "" {
				// Recover passes an unbalanced "(MIT" through unchanged;
				// such a result would still break the join.
				if !license.ParsesAsExpression(rec) {
					rec = license.LicenseRef(text)
				}
				if rec != "" {
					text = rec
				}
			}
		}
		parts = append(parts, text)
	}

	for i, p := range parts {
		parts[i] = license.ParenthesizeCompound(p)
	}
	return strings.Join(parts, " AND ")
}

// extractSourceRepo derives (source_repo, source_ref) for #332 from the BOM's
// metadata.component — the product the BOM is about. Component-level entries
// in the components list are dependencies; their vcs references name *their*
// repos and must not be attributed to the product.
//
//  1. metadata.component.externalReferences[type=vcs].url — the CycloneDX
//     way to say "the source lives here".
//  2. pedigree.commits[0].uid as the ref if the vcs URL carried none:
//     generators that fill pedigree list the build commit first.
//  3. (#355) metadata.component.externalReferences[type=distribution] when
//     it is *evidently* a forge URL (release download, tag, .git). The CDX
//     counterpart of the SPDX documentNamespace fallback; serialNumber itself
//     is a urn:uuid by spec and never names a repository. Held to
//     NormalizeStrict so registry tarballs and CDN links are not mistaken
//     for repos.
func extractSourceRepo(doc *CDXDocument) (repo, ref string) {
	root := doc.Metadata.Component
	if root == nil {
		return "", ""
	}

	for _, er := range root.ExternalReferences {
		if er.Type != "vcs" {
			continue
		}
		if r, rf := sourcerepo.Normalize(er.URL); r != "" {
			repo, ref = r, rf
			break
		}
	}

	if repo == "" {
		for _, er := range root.ExternalReferences {
			if er.Type != "distribution" && er.Type != "distribution-intake" {
				continue
			}
			if r, rf := sourcerepo.NormalizeStrict(er.URL); r != "" {
				repo, ref = r, rf
				break
			}
		}
	}

	if repo == "" {
		return "", ""
	}

	if ref == "" && root.Pedigree != nil && len(root.Pedigree.Commits) > 0 {
		ref = strings.TrimSpace(root.Pedigree.Commits[0].UID)
	}

	return repo, ref
}

// extractGroupingSignals returns the package URL of the component the BOM
// describes and who makes or ships it. Both feed the parent grouping of
// projects (internal/projectgroup) for products that have no repository URL.
//
// Supplier precedence: the manufacturer (who makes it) over the supplier (who
// ships it), document-level metadata over the component's own fields. The
// 1.5 spelling "manufacture" is accepted next to 1.6's "manufacturer".
func extractGroupingSignals(doc *CDXDocument) (rootPURL, supplier string) {
	root := doc.Metadata.Component
	if root != nil {
		rootPURL = strings.TrimSpace(root.PURL)
	}
	candidates := []*CDXOrganization{doc.Metadata.Manufacturer, doc.Metadata.Manufacture}
	if root != nil {
		candidates = append(candidates, root.Manufacturer)
	}
	candidates = append(candidates, doc.Metadata.Supplier)
	if root != nil {
		candidates = append(candidates, root.Supplier)
	}
	for _, c := range candidates {
		if c != nil && strings.TrimSpace(c.Name) != "" {
			return rootPURL, strings.TrimSpace(c.Name)
		}
	}
	return rootPURL, ""
}

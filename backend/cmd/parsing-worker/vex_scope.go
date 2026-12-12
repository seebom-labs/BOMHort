package main

import (
	"context"
	"log"
	"sort"

	"github.com/seebom-labs/bomhort/backend/internal/sanitize"
	"github.com/seebom-labs/bomhort/backend/internal/sourcerepo"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// sbomResolver is the lookup surface scopeVEXStatements needs; satisfied by
// *clickhouse.Client and mockable in tests.
type sbomResolver interface {
	ResolveSBOMByProductRef(ctx context.Context, ref string) (string, error)
}

// scopeVEXStatements assigns each parsed VEX statement to the SBOM whose
// product it describes (#350).
//
// Precedence:
//
//  1. Explicit mapping: the upload carried ?sbom_id= (job.TargetSBOMID) —
//     every statement in the document is scoped to that SBOM.
//  2. Automatic: the statement's product @id is resolved against the sboms
//     table (sbom_id, source_repo, document_namespace, document_name).
//     Repo-URL product IRIs are normalised first so
//     "git+https://…/repo.git@v1" matches the stored source_repo form.
//  3. Fallback: no match — the statement is stored unscoped (sbom_id ”). Per
//     the OpenVEX spec "a valid statement MUST identify a product", so an
//     unresolved product means the statement applies to no SBOM here: it is
//     kept for audit/listing but never suppresses findings (the resolution
//     queries only consider statements scoped to the SBOM being viewed). The
//     unresolved product refs are returned, sorted and deduplicated, so the
//     ingest can warn the operator to re-upload with ?sbom_id=. The rescue
//     pass re-checks the same statements after every SBOM ingest and stays
//     quiet about them: they were already reported when their document was
//     ingested.
//
// Resolution results are memoised per product ref: documents typically repeat
// the same product across statements.
//
// Resolving the ref is also what tells a product-wide statement (products[]
// with no subcomponents[]) apart from the component shape where the product @id
// *is* the vulnerable purl: only the sboms table knows whether a ref names a
// product. A ref that resolves is a product, so the statement covers every
// component of it and ProductPURL becomes models.VEXProductWide.
func scopeVEXStatements(ctx context.Context, resolver sbomResolver, job models.IngestionJob, stmts []models.VEXStatement) []string {
	if job.TargetSBOMID != "" {
		for i := range stmts {
			stmts[i].SBOMID = job.TargetSBOMID
			// An explicit ?sbom_id= names the product outright, so a statement
			// without subcomponents covers that product as a whole.
			if stmts[i].ProductWide {
				stmts[i].ProductPURL = models.VEXProductWide
			}
		}
		return nil
	}

	cache := make(map[string]string)
	unresolved := make(map[string]struct{})
	resolve := func(ref string) string {
		if sbomID, seen := cache[ref]; seen {
			return sbomID
		}
		sbomID, err := resolver.ResolveSBOMByProductRef(ctx, ref)
		if err != nil {
			log.Printf("  WARNING: VEX %s: failed to resolve product %q: %v", sanitize.LogParamLimit(job.SourceFile, 0), ref, err)
			sbomID = ""
		}
		// Retry with the normalised repo-URL form: product IRIs like
		// "git+https://host/org/repo.git@v1.2.3" should match the
		// source_repo column, which stores the normalised URL (#332).
		if sbomID == "" {
			if norm, _ := sourcerepo.Normalize(ref); norm != "" && norm != ref {
				sbomID, err = resolver.ResolveSBOMByProductRef(ctx, norm)
				if err != nil {
					log.Printf("  WARNING: VEX %s: failed to resolve product %q: %v", sanitize.LogParamLimit(job.SourceFile, 0), norm, err)
					sbomID = ""
				}
			}
		}
		cache[ref] = sbomID
		return sbomID
	}

	for i := range stmts {
		ref := stmts[i].ProductRef
		if ref == "" {
			continue
		}
		sbomID := resolve(ref)
		// The product ref is the product's @id. A product without
		// subcomponents may also carry a purl identifier (it is then the
		// ProductPURL); try that too, as it was the only ref tried before
		// the @id was kept separately.
		if sbomID == "" && stmts[i].ProductWide && stmts[i].ProductPURL != "" && stmts[i].ProductPURL != ref {
			sbomID = resolve(stmts[i].ProductPURL)
		}
		if sbomID == "" {
			unresolved[ref] = struct{}{}
			continue
		}
		stmts[i].SBOMID = sbomID
		// The ref names a product, so a statement carrying no subcomponents
		// applies to every component of that product. Left as the raw ref when
		// unresolved: it is inert either way, and keeping the original value
		// makes the ingest warning actionable.
		if stmts[i].ProductWide {
			stmts[i].ProductPURL = models.VEXProductWide
		}
	}

	refs := make([]string, 0, len(unresolved))
	for ref := range unresolved {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	return refs
}

// warnUnresolvedVEXProducts logs the products of a VEX document that matched
// no SBOM, once per product, when the document is ingested.
func warnUnresolvedVEXProducts(sourceFile string, refs []string) {
	for _, ref := range refs {
		log.Printf("  WARNING: VEX %s: product %q matches no SBOM — statements stored unscoped and will not suppress any findings. Map explicitly with ?sbom_id= on upload.", sanitize.LogParamLimit(sourceFile, 0), ref)
	}
}

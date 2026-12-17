package main

import (
	"context"
	"log"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/sanitize"
	"github.com/seebom-labs/bomhort/backend/internal/sourcerepo"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// sbomResolver is the lookup surface scopeVEXStatements needs; satisfied by
// *clickhouse.Client and mockable in tests.
type sbomResolver interface {
	ResolveSBOMsByProductRef(ctx context.Context, ref string) ([]clickhouse.SBOMScopeTarget, error)
}

func deriveScopedVEXID(baseID uuid.UUID, sbomID string) uuid.UUID {
	if sbomUUID, err := uuid.Parse(sbomID); err == nil {
		return uuid.NewSHA1(sbomUUID, baseID[:])
	}
	return uuid.NewSHA1(uuid.NameSpaceURL, append([]byte(sbomID+":"), baseID[:]...))
}

// Clones and explicit uploads derive different IDs for the same statement.
func vexStatementContent(s models.VEXStatement) models.VEXStatement {
	s.IngestedAt = time.Time{}
	s.VEXID = uuid.Nil
	s.SourceFile = ""
	s.Cluster = ""
	s.Namespace = ""
	s.Project = ""
	s.Origin = ""
	s.ProductWide = false
	if s.ActionStatementTimestamp.IsZero() {
		s.ActionStatementTimestamp = time.Unix(0, 0)
	}
	if s.VEXTimestamp.IsZero() {
		s.VEXTimestamp = time.Unix(0, 0)
	}
	s.ActionStatementTimestamp = s.ActionStatementTimestamp.UTC().Truncate(time.Second)
	s.VEXTimestamp = s.VEXTimestamp.UTC().Truncate(time.Second)
	return s
}

func withoutExistingVEXStatements(statements, existing []models.VEXStatement) []models.VEXStatement {
	type key struct {
		document, sbom, product, purl, vulnerability string
	}
	identity := func(s models.VEXStatement) key {
		return key{s.DocumentID, s.SBOMID, s.ProductRef, s.ProductPURL, s.VulnID}
	}
	seen := make(map[key]models.VEXStatement, len(existing))
	for _, s := range existing {
		seen[identity(s)] = s
	}

	out := make([]models.VEXStatement, 0, len(statements))
	for _, s := range statements {
		if previous, ok := seen[identity(s)]; ok {
			// The parser uses ingestion time when no timestamp was supplied.
			if s.VEXTimestamp.Equal(s.IngestedAt) {
				s.VEXTimestamp = previous.VEXTimestamp
			}
			if vexStatementContent(s) == vexStatementContent(previous) {
				continue
			}
			s.VEXID = previous.VEXID
		}
		out = append(out, s)
	}
	return out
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
//     queries only consider statements scoped to the SBOM being viewed). A
//     warning is logged so the operator can re-upload with ?sbom_id=.
//
// Resolution results are memoised per product ref: documents typically repeat
// the same product across statements.
//
// Resolving the ref is also what tells a product-wide statement (products[]
// with no subcomponents[]) apart from the component shape where the product @id
// *is* the vulnerable purl: only the sboms table knows whether a ref names a
// product. A ref that resolves is a product, so the statement covers every
// component of it and ProductPURL becomes models.VEXProductWide.
func scopeVEXStatements(ctx context.Context, resolver sbomResolver, job models.IngestionJob, stmts []models.VEXStatement) []models.VEXStatement {
	if job.TargetSBOMID != "" {
		out := make([]models.VEXStatement, len(stmts))
		copy(out, stmts)
		for i := range out {
			out[i].SBOMID = job.TargetSBOMID
			out[i].VEXID = deriveScopedVEXID(stmts[i].VEXID, job.TargetSBOMID)
			// An explicit ?sbom_id= names the product outright, so a statement
			// without subcomponents covers that product as a whole.
			if out[i].ProductWide {
				out[i].ProductPURL = models.VEXProductWide
			}
		}
		return out
	}

	cache := make(map[string][]clickhouse.SBOMScopeTarget)
	unresolved := make(map[string]struct{})
	resolve := func(ref string) []clickhouse.SBOMScopeTarget {
		if targets, seen := cache[ref]; seen {
			return targets
		}
		targets, err := resolver.ResolveSBOMsByProductRef(ctx, ref)
		if err != nil {
			log.Printf("  WARNING: VEX %s: failed to resolve product %q: %v", sanitize.LogParamLimit(job.SourceFile, 0), ref, err)
			targets = nil
		}
		// Retry with the normalised repo-URL form: product IRIs like
		// "git+https://host/org/repo.git@v1.2.3" should match the
		// source_repo column, which stores the normalised URL (#332).
		if len(targets) == 0 {
			if norm, _ := sourcerepo.Normalize(ref); norm != "" && norm != ref {
				targets, err = resolver.ResolveSBOMsByProductRef(ctx, norm)
				if err != nil {
					log.Printf("  WARNING: VEX %s: failed to resolve product %q: %v", sanitize.LogParamLimit(job.SourceFile, 0), norm, err)
					targets = nil
				}
			}
		}
		cache[ref] = targets
		return targets
	}

	out := make([]models.VEXStatement, 0, len(stmts))
	for _, stmt := range stmts {
		ref := stmt.ProductRef
		if ref == "" {
			out = append(out, stmt)
			continue
		}
		targets := resolve(ref)
		// The product ref is the product's @id. A product without
		// subcomponents may also carry a purl identifier (it is then the
		// ProductPURL); try that too, as it was the only ref tried before
		// the @id was kept separately.
		if len(targets) == 0 && stmt.ProductWide && stmt.ProductPURL != "" && stmt.ProductPURL != ref {
			targets = resolve(stmt.ProductPURL)
		}
		if len(targets) == 0 {
			unresolved[ref] = struct{}{}
			out = append(out, stmt)
			continue
		}
		for _, target := range targets {
			scoped := stmt
			scoped.SBOMID = target.SBOMID
			scoped.VEXID = deriveScopedVEXID(stmt.VEXID, target.SBOMID)
			scoped.Cluster = target.Cluster
			scoped.Namespace = target.Namespace
			scoped.Project = target.Project
			// The ref names a product, so a statement carrying no subcomponents
			// applies to every component of that product. Left as the raw ref when
			// unresolved: it is inert either way, and keeping the original value
			// makes the warning above actionable.
			if scoped.ProductWide {
				scoped.ProductPURL = models.VEXProductWide
			}
			out = append(out, scoped)
		}
	}

	for ref := range unresolved {
		log.Printf("  WARNING: VEX %s: product %q matches no SBOM — statements stored unscoped and will not suppress any findings. Map explicitly with ?sbom_id= on upload.", sanitize.LogParamLimit(job.SourceFile, 0), ref)
	}
	return out
}

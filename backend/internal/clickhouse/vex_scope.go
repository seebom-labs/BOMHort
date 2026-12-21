package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// SBOMScopeTarget identifies an SBOM matched by product ref together with the
// ownership tuple VEX rows scoped to it must carry.
type SBOMScopeTarget struct {
	SBOMID    string
	Cluster   string
	Namespace string
	Project   string
}

// ResolveSBOMsByProductRef maps an OpenVEX product identifier to the newest
// matching SBOM together with any reused copies sharing its content hash (#350, #637).
//
// A VEX statement's product @id names the deliverable an SBOM describes.
// Producers use different identity schemes, so the primary lookup tries:
//
//  1. sbom_id, bare or as urn:uuid:<sbom_id> — the caller already knows the
//     SBOM (explicit upload mapping, or a BOMHort OpenVEX export, #533).
//  2. source_repo — the normalised repository URL (#332); VEXViper and other
//     repo-scoped producers emit the repo URL as the product IRI.
//  3. document_namespace / document_name — SPDX document identity, for
//     producers that reference the SBOM document itself.
//
// Once that newest match is found, only SBOMs with the same sha256_hash are
// added so older versions or separate builds sharing a repository are left untouched.
// Returns nil when nothing matches — the statement is then stored unscoped
// (global), preserving pre-#350 behaviour for component-style VEX documents.
func (c *Client) ResolveSBOMsByProductRef(ctx context.Context, ref string) ([]SBOMScopeTarget, error) {
	if ref == "" {
		return nil, nil
	}
	var primary SBOMScopeTarget
	var sha256Hash string
	err := c.Conn.QueryRow(ctx, `
		SELECT toString(sbom_id), cluster, namespace, project, toString(sha256_hash)
		FROM sboms FINAL
		WHERE toString(sbom_id) = ?
		   OR concat('urn:uuid:', toString(sbom_id)) = ?
		   OR (source_repo != '' AND source_repo = ?)
		   OR (document_namespace != '' AND document_namespace = ?)
		   OR (document_name != '' AND document_name = ?)
		-- An SBOM named by its id wins outright: a namespace or repository
		-- can be shared by several SBOMs (CycloneDX revisions share their
		-- serialNumber), and then the newest one is taken.
		ORDER BY (toString(sbom_id) = ? OR concat('urn:uuid:', toString(sbom_id)) = ?) DESC, ingested_at DESC
		LIMIT 1
	`, ref, ref, ref, ref, ref, ref, ref).Scan(&primary.SBOMID, &primary.Cluster, &primary.Namespace, &primary.Project, &sha256Hash)
	if err != nil {
		if isNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to resolve SBOM for product ref %q: %w", ref, err)
	}

	hash := strings.TrimRight(sha256Hash, "\x00")
	// A ref that names the SBOM by its id, bare or as an export's product,
	// means that SBOM alone: its copies keep their own decisions.
	if hash == "" || ref == primary.SBOMID || ref == ExportProductRef(primary.SBOMID) {
		return []SBOMScopeTarget{primary}, nil
	}

	rows, err := c.Conn.Query(ctx, `
		SELECT toString(sbom_id), cluster, namespace, project
		FROM sboms FINAL
		WHERE sha256_hash = ?
		ORDER BY ingested_at DESC
	`, hash)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve SBOM copies for product ref %q: %w", ref, err)
	}
	defer rows.Close()

	targets := []SBOMScopeTarget{primary}
	seen := map[string]struct{}{primary.SBOMID: {}}
	for rows.Next() {
		var t SBOMScopeTarget
		if err := rows.Scan(&t.SBOMID, &t.Cluster, &t.Namespace, &t.Project); err != nil {
			return nil, fmt.Errorf("failed to scan resolved SBOM target for %q: %w", ref, err)
		}
		if _, dup := seen[t.SBOMID]; dup {
			continue
		}
		seen[t.SBOMID] = struct{}{}
		targets = append(targets, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate resolved SBOMs for product ref %q: %w", ref, err)
	}
	return targets, nil
}

// ResolveSBOMByProductRef resolves the most recent matching SBOM for ref, or ""
// when nothing matches.
func (c *Client) ResolveSBOMByProductRef(ctx context.Context, ref string) (string, error) {
	targets, err := c.ResolveSBOMsByProductRef(ctx, ref)
	if err != nil || len(targets) == 0 {
		return "", err
	}
	return targets[0].SBOMID, nil
}

// QueryVEXDocumentStatementsForTarget returns statements for one document and SBOM.
func (c *Client) QueryVEXDocumentStatementsForTarget(ctx context.Context, documentID, sbomID string) ([]models.VEXStatement, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT document_id, sbom_id, product_ref, product_purl, vuln_id, status,
		       justification, impact_statement, action_statement,
		       action_statement_timestamp, vex_timestamp, author, role, tooling,
		       status_notes
		FROM vex_statements FINAL
		WHERE document_id = ? AND sbom_id = ?
	`, documentID, sbomID)
	if err != nil {
		return nil, fmt.Errorf("failed to query VEX document %s for SBOM %s: %w", documentID, sbomID, err)
	}
	defer rows.Close()

	var statements []models.VEXStatement
	for rows.Next() {
		var s models.VEXStatement
		if err := rows.Scan(
			&s.DocumentID, &s.SBOMID, &s.ProductRef, &s.ProductPURL, &s.VulnID, &s.Status,
			&s.Justification, &s.ImpactStatement, &s.ActionStatement,
			&s.ActionStatementTimestamp, &s.VEXTimestamp, &s.Author, &s.Role, &s.Tooling,
			&s.StatusNotes,
		); err != nil {
			return nil, fmt.Errorf("failed to scan VEX document statement: %w", err)
		}
		statements = append(statements, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read VEX document statements: %w", err)
	}
	return statements, nil
}

// QuerySBOMVEXStatements lists the VEX statements scoped to one SBOM (#350).
// Unscoped ("global") statements are not returned: a statement without a
// resolved product scope says nothing about this SBOM.
func (c *Client) QuerySBOMVEXStatements(ctx context.Context, sbomID string) ([]dto.VEXStatementItem, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT vex_id, document_id, source_file, sbom_id, product_purl,
			   vuln_id, status, justification, impact_statement,
			   action_statement, vex_timestamp, ingested_at,
			   author, role, tooling, status_notes
		FROM vex_statements FINAL
		WHERE sbom_id = ?
		ORDER BY vex_timestamp DESC
	`, sbomID)
	if err != nil {
		return nil, fmt.Errorf("failed to query vex statements for sbom %s: %w", sbomID, err)
	}
	defer rows.Close()

	var items []dto.VEXStatementItem
	for rows.Next() {
		var item dto.VEXStatementItem
		var vexTimestamp, ingestedAt time.Time
		if err := rows.Scan(
			&item.VEXID, &item.DocumentID, &item.SourceFile, &item.SBOMID, &item.ProductPURL,
			&item.VulnID, &item.Status, &item.Justification, &item.ImpactStatement,
			&item.ActionStatement, &vexTimestamp, &ingestedAt,
			&item.Author, &item.Role, &item.Tooling, &item.StatusNotes,
		); err != nil {
			return nil, fmt.Errorf("failed to scan vex row: %w", err)
		}
		item.VEXTimestamp = vexTimestamp.Format(time.RFC3339)
		item.IngestedAt = ingestedAt.Format(time.RFC3339)
		items = append(items, item)
	}
	if items == nil {
		items = []dto.VEXStatementItem{}
	}
	if err := c.attachVEXAliases(ctx, items); err != nil {
		return nil, err
	}
	return items, nil
}

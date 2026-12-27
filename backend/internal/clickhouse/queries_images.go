package clickhouse

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

var ErrImageNotFound = errors.New("image not found")

type ImageSBOMRef struct {
	SBOMID             uuid.UUID
	Cluster, Namespace string
	Project            string
	ImageRef           string
	ImageDigest        string
	SHA256Hash         string
	Origin             string
	WorkloadKind       string
	WorkloadName       string
	WorkloadUID        string
}

func (c *Client) QueryImages(ctx context.Context, page, pageSize uint64) (*dto.PaginatedResponse[dto.ImageListItem], error) {
	if page == 0 {
		page = 1
	}
	var total uint64
	if err := c.Conn.QueryRow(ctx, "SELECT uniqExact(tuple(image_ref, image_digest)) FROM sboms FINAL WHERE image_digest != ''").Scan(&total); err != nil {
		return nil, fmt.Errorf("failed to count images: %w", err)
	}
	offset, ok := imagePageOffset(page, pageSize)
	if !ok {
		return &dto.PaginatedResponse[dto.ImageListItem]{Data: []dto.ImageListItem{}, Total: total, Page: page, PageSize: pageSize}, nil
	}
	rows, err := c.Conn.Query(ctx, `
		SELECT s.image_ref, s.image_digest, count(), max(s.ingested_at), min(s.ingested_at),
		       multiIf(max(ifNull(v.severity_rank, 0)) >= 5, 'CRITICAL',
		               max(ifNull(v.severity_rank, 0)) = 4, 'HIGH',
		               max(ifNull(v.severity_rank, 0)) = 3, 'MEDIUM',
		               max(ifNull(v.severity_rank, 0)) = 2, 'LOW',
		               max(ifNull(v.severity_rank, 0)) = 1, 'UNKNOWN', 'NONE')
		FROM (SELECT * FROM sboms FINAL) AS s
		LEFT JOIN (
			SELECT image_digest, max(multiIf(severity = 'CRITICAL', 5, severity = 'HIGH', 4,
				severity = 'MEDIUM', 3, severity = 'LOW', 2, 1)) AS severity_rank
			FROM vulnerabilities FINAL WHERE image_digest != '' GROUP BY image_digest
		) AS v ON s.image_digest = v.image_digest
		WHERE s.image_digest != ''
		GROUP BY s.image_ref, s.image_digest
		ORDER BY max(s.ingested_at) DESC, s.image_ref, s.image_digest
		LIMIT ? OFFSET ?`, pageSize, offset)
	if err != nil {
		return nil, fmt.Errorf("failed to query images: %w", err)
	}
	defer rows.Close()
	items := make([]dto.ImageListItem, 0)
	for rows.Next() {
		var item dto.ImageListItem
		var lastSeen, firstSeen time.Time
		if err := rows.Scan(&item.ImageRef, &item.Digest, &item.SBOMCount, &lastSeen, &firstSeen, &item.WorstSeverity); err != nil {
			return nil, fmt.Errorf("failed to scan image: %w", err)
		}
		item.FirstSeenAt = firstSeen.Format(time.RFC3339)
		item.LastSeenAt = lastSeen.Format(time.RFC3339)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read images: %w", err)
	}
	return &dto.PaginatedResponse[dto.ImageListItem]{Data: items, Total: total, Page: page, PageSize: pageSize}, nil
}

func (c *Client) QueryImage(ctx context.Context, digest string, page, pageSize uint64) (*dto.ImageDetail, error) {
	if page == 0 {
		page = 1
	}
	var total uint64
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM sboms FINAL WHERE image_digest = ?", digest).Scan(&total); err != nil {
		return nil, fmt.Errorf("failed to count image SBOMs: %w", err)
	}
	if total == 0 {
		return nil, ErrImageNotFound
	}
	offset, ok := imagePageOffset(page, pageSize)
	if !ok {
		return &dto.ImageDetail{Digest: digest, SBOMs: []dto.ImageSBOM{}, Total: total, Page: page, PageSize: pageSize}, nil
	}
	rows, err := c.Conn.Query(ctx, `
		SELECT sbom_id, source_file, document_name, document_version, image_ref, origin,
		       cluster, namespace, project, ingested_at,
		       workload_kind, workload_name, workload_uid
		FROM sboms FINAL
		WHERE image_digest = ?
		ORDER BY ingested_at DESC
		LIMIT ? OFFSET ?`, digest, pageSize, offset)
	if err != nil {
		return nil, fmt.Errorf("failed to query image %s: %w", digest, err)
	}
	defer rows.Close()
	detail := &dto.ImageDetail{Digest: digest, SBOMs: make([]dto.ImageSBOM, 0), Total: total, Page: page, PageSize: pageSize}
	for rows.Next() {
		var item dto.ImageSBOM
		var id uuid.UUID
		var ingestedAt time.Time
		if err := rows.Scan(&id, &item.SourceFile, &item.DocumentName, &item.DocumentVersion, &item.ImageRef, &item.Origin,
			&item.Cluster, &item.Namespace, &item.Project, &ingestedAt,
			&item.WorkloadKind, &item.WorkloadName, &item.WorkloadUID); err != nil {
			return nil, fmt.Errorf("failed to scan image SBOM: %w", err)
		}
		item.SBOMID = id.String()
		item.IngestedAt = ingestedAt.Format(time.RFC3339)
		detail.SBOMs = append(detail.SBOMs, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read image SBOMs: %w", err)
	}
	return detail, nil
}

func imagePageOffset(page, pageSize uint64) (uint64, bool) {
	if page == 0 || pageSize != 0 && page-1 > ^uint64(0)/pageSize {
		return 0, false
	}
	return (page - 1) * pageSize, true
}

func (c *Client) ImageExists(ctx context.Context, digest string) (bool, error) {
	var count uint64
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM sboms FINAL WHERE image_digest = ?", digest).Scan(&count); err != nil {
		return false, fmt.Errorf("failed to check image existence: %w", err)
	}
	return count > 0, nil
}

func (c *Client) QueryImageOwner(ctx context.Context, digest string) (*ImageSBOMRef, error) {
	var ref ImageSBOMRef
	err := c.Conn.QueryRow(ctx, `
		SELECT sbom_id, cluster, namespace, project, image_ref, image_digest, toString(sha256_hash), origin
		FROM sboms FINAL
		WHERE image_digest = ?
		ORDER BY ingested_at DESC
		LIMIT 1`, digest).Scan(&ref.SBOMID, &ref.Cluster, &ref.Namespace, &ref.Project, &ref.ImageRef, &ref.ImageDigest, &ref.SHA256Hash, &ref.Origin)
	if err != nil {
		if isNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to query image owner: %w", err)
	}
	return &ref, nil
}

func (c *Client) FindImageByDigest(ctx context.Context, digest string) (*ImageSBOMRef, error) {
	return c.QueryImageOwner(ctx, digest)
}

func (c *Client) FindSBOMByHash(ctx context.Context, hash string) (*ImageSBOMRef, error) {
	var ref ImageSBOMRef
	err := c.Conn.QueryRow(ctx, `
		SELECT sbom_id, cluster, namespace, project, image_ref, image_digest, toString(sha256_hash), origin
		FROM sboms FINAL
		WHERE sha256_hash = ?
		ORDER BY ingested_at DESC
		LIMIT 1`, hash).Scan(&ref.SBOMID, &ref.Cluster, &ref.Namespace, &ref.Project, &ref.ImageRef, &ref.ImageDigest, &ref.SHA256Hash, &ref.Origin)
	if err != nil {
		if isNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to query SBOM by content hash: %w", err)
	}
	return &ref, nil
}

func (c *Client) FindSBOMByID(ctx context.Context, sbomID string) (*ImageSBOMRef, error) {
	var ref ImageSBOMRef
	err := c.Conn.QueryRow(ctx, `
		SELECT sbom_id, cluster, namespace, project, origin
		FROM sboms FINAL
		WHERE sbom_id = ?
		LIMIT 1`, sbomID).Scan(&ref.SBOMID, &ref.Cluster, &ref.Namespace, &ref.Project, &ref.Origin)
	if err != nil {
		if isNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to query SBOM by id: %w", err)
	}
	return &ref, nil
}

func (c *Client) FindSBOMByHashOwner(ctx context.Context, hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*ImageSBOMRef, error) {
	var ref ImageSBOMRef
	err := c.Conn.QueryRow(ctx, `
		SELECT sbom_id, cluster, namespace, project, image_ref, image_digest, toString(sha256_hash), origin, workload_kind, workload_name, workload_uid
		FROM sboms FINAL
		WHERE sha256_hash = ? AND cluster = ? AND namespace = ? AND project = ? AND origin = ? AND workload_kind = ? AND workload_name = ? AND workload_uid = ?
		ORDER BY ingested_at DESC
		LIMIT 1`, hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID).Scan(&ref.SBOMID, &ref.Cluster, &ref.Namespace, &ref.Project, &ref.ImageRef, &ref.ImageDigest, &ref.SHA256Hash, &ref.Origin, &ref.WorkloadKind, &ref.WorkloadName, &ref.WorkloadUID)
	if err != nil {
		if isNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to query SBOM by hash and ownership: %w", err)
	}
	return &ref, nil
}

func (c *Client) FindPendingSBOMJob(ctx context.Context, hash, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*models.IngestionJob, error) {
	if hash == "" {
		return nil, nil
	}
	jobs, err := c.selectJobsWhere(ctx,
		"WHERE q.sha256_hash = ?", []any{hash},
		"latest_status IN ('pending', 'processing') AND cluster = ? AND namespace = ? AND project = ? AND origin = ? AND workload_kind = ? AND workload_name = ? AND workload_uid = ?",
		1, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID)
	if err != nil {
		return nil, fmt.Errorf("failed to query pending SBOM job: %w", err)
	}
	if len(jobs) == 0 {
		return nil, nil
	}
	return &jobs[0], nil
}

// FindEarlierActiveSBOMJob returns an active ('pending' or 'processing') SBOM
// job with the same content hash whose deterministic order (min_created, job_id)
// precedes job, so another worker processing an identical SBOM defers until
// the earlier job establishes the base SBOM row.
func (c *Client) FindEarlierActiveSBOMJob(ctx context.Context, hash string, job models.IngestionJob) (*models.IngestionJob, error) {
	if hash == "" || job.JobID == uuid.Nil || job.CreatedAt.IsZero() {
		return nil, nil
	}
	createdMs := job.CreatedAt.UnixMilli()
	jobs, err := c.selectJobsWhere(ctx,
		"WHERE q.sha256_hash = ?", []any{hash},
		`latest_status IN ('pending', 'processing')
		 AND (job_type = '' OR job_type = ?)
		 AND job_id != ?
		 AND (min_created < fromUnixTimestamp64Milli(?) OR (min_created = fromUnixTimestamp64Milli(?) AND toString(job_id) < ?))`,
		1, models.JobTypeSBOM, job.JobID, createdMs, createdMs, job.JobID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to query earlier active SBOM job: %w", err)
	}
	if len(jobs) == 0 {
		return nil, nil
	}
	return &jobs[0], nil
}

func (c *Client) FindPendingImageJob(ctx context.Context, digest, imageRef, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*models.IngestionJob, error) {
	if digest == "" {
		return nil, nil
	}
	jobs, err := c.selectJobsWhere(ctx,
		"WHERE q.image_digest = ?", []any{digest},
		"latest_status IN ('pending', 'processing') AND image_ref = ? AND cluster = ? AND namespace = ? AND project = ? AND origin = ? AND workload_kind = ? AND workload_name = ? AND workload_uid = ?",
		1, imageRef, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID)
	if err != nil {
		return nil, fmt.Errorf("failed to query pending image job: %w", err)
	}
	if len(jobs) == 0 {
		return nil, nil
	}
	return &jobs[0], nil
}

func (c *Client) FindImageByDigestOwner(ctx context.Context, digest, imageRef, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (*ImageSBOMRef, error) {
	var ref ImageSBOMRef
	err := c.Conn.QueryRow(ctx, `
		SELECT sbom_id, cluster, namespace, project, image_ref, image_digest, toString(sha256_hash), origin, workload_kind, workload_name, workload_uid
		FROM sboms FINAL
		WHERE image_digest = ? AND image_ref = ? AND cluster = ? AND namespace = ? AND project = ? AND origin = ? AND workload_kind = ? AND workload_name = ? AND workload_uid = ?
		ORDER BY ingested_at DESC
		LIMIT 1`, digest, imageRef, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID).Scan(&ref.SBOMID, &ref.Cluster, &ref.Namespace, &ref.Project, &ref.ImageRef, &ref.ImageDigest, &ref.SHA256Hash, &ref.Origin, &ref.WorkloadKind, &ref.WorkloadName, &ref.WorkloadUID)
	if err != nil {
		if isNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to query image by ownership: %w", err)
	}
	return &ref, nil
}

// DeterministicCloneID derives the stable target sbom_id for an SBOM reused
// under another ownership tuple so gateway clones and concurrent worker ingests
// converge on the same identifier.
func DeterministicCloneID(contentKey, imageRef, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID string) (uuid.UUID, error) {
	identity, err := json.Marshal([]string{contentKey, imageRef, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID})
	if err != nil {
		return uuid.Nil, fmt.Errorf("failed to encode cloned SBOM identity: %w", err)
	}
	return uuid.NewSHA1(uuid.NameSpaceURL, identity), nil
}

// CloneImageSBOM reuses the already-parsed SBOM data for another ownership
// tuple. The deterministic target id makes retries replace partial child rows.
// contentKey selects content-hash or opt-in image-digest identity independently
// of the image metadata stored on the copy.
func (c *Client) CloneImageSBOM(ctx context.Context, source ImageSBOMRef, contentKey, digest, imageRef, sourceRepo, sourceRef, cluster, namespace, project, parent, origin, uploadedBy string, tags []string, workloadKind, workloadName, workloadUID string) (string, error) {
	if contentKey == "" {
		contentKey = source.SHA256Hash
	}
	if contentKey == "" {
		contentKey = source.SBOMID.String()
	}
	effectiveImageRef := imageRef
	if effectiveImageRef == "" {
		effectiveImageRef = source.ImageRef
	}
	targetID, err := DeterministicCloneID(contentKey, effectiveImageRef, cluster, namespace, project, origin, workloadKind, workloadName, workloadUID)
	if err != nil {
		return "", err
	}
	if tags == nil {
		tags = []string{}
	}
	var sourceExists uint64
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM sboms FINAL WHERE sbom_id = ?", source.SBOMID).Scan(&sourceExists); err != nil {
		return "", fmt.Errorf("failed to verify source SBOM: %w", err)
	}
	if sourceExists == 0 {
		return "", ErrImageNotFound
	}
	effectiveDigest := digest
	if effectiveDigest == "" {
		effectiveDigest = source.ImageDigest
	}
	cloneStatements := []struct {
		table string
		query string
		args  []any
	}{
		{"sbom_packages", `
			INSERT INTO sbom_packages (
				ingested_at, sbom_id, source_file, package_spdx_ids, package_names,
				package_versions, package_purls, package_licenses, package_license_sources,
				rel_source_indices, rel_target_indices, rel_types, package_depths,
				license_discrepancy, lookalike_of,
				cluster, namespace, project, image_digest
			)
			SELECT now(), ?, source_file, package_spdx_ids, package_names,
			       package_versions, package_purls, package_licenses, package_license_sources,
			       rel_source_indices, rel_target_indices, rel_types, package_depths,
			       if(length(license_discrepancy) = length(package_names), license_discrepancy, arrayResize(CAST([], 'Array(String)'), length(package_names), '')),
			       if(length(lookalike_of) = length(package_names), lookalike_of, arrayResize(CAST([], 'Array(String)'), length(package_names), '')),
			       ?, ?, ?, if(? != '', ?, image_digest)
			FROM sbom_packages FINAL WHERE sbom_id = ?`,
			[]any{targetID, cluster, namespace, project, effectiveDigest, effectiveDigest, source.SBOMID}},
		{"vulnerabilities", `
			INSERT INTO vulnerabilities (
				discovered_at, sbom_id, source_file, purl, vuln_id, severity,
				cvss_score, cvss_vector, cvss_version, summary,
				affected_versions, fixed_version, osv_json, aliases, cwe_ids, dependency_depth,
				advisory_source, advisory_status, component_location,
				cluster, namespace, project, image_digest,
				reachability, evidence_source, evidence_ref, evidence_at,
				finding_kind
			)
			SELECT now(), ?, source_file, purl, vuln_id, severity,
			       cvss_score, cvss_vector, cvss_version, summary,
			       affected_versions, fixed_version, osv_json, aliases, cwe_ids, dependency_depth,
			       advisory_source, advisory_status, component_location,
			       ?, ?, ?, if(? != '', ?, image_digest), reachability, evidence_source, evidence_ref, evidence_at,
			       finding_kind
			FROM vulnerabilities FINAL WHERE sbom_id = ?`,
			[]any{targetID, cluster, namespace, project, effectiveDigest, effectiveDigest, source.SBOMID}},
		{"license_compliance", `
			INSERT INTO license_compliance (
				checked_at, sbom_id, source_file, license_id, category, package_count,
				non_compliant_packages, exempted_packages, exemption_reason,
				cluster, namespace, project
			)
			SELECT now(), ?, source_file, license_id, category, package_count,
			       non_compliant_packages, exempted_packages, exemption_reason,
			       ?, ?, ?
			FROM license_compliance FINAL WHERE sbom_id = ?`,
			[]any{targetID, cluster, namespace, project, source.SBOMID}},
		{"document_store", `
			INSERT INTO document_store (
				stored_at, sbom_id, cluster, namespace, project, source_file,
				storage_backend, storage_ref, sha256_hash, size_bytes, content_type,
				content_encoding, stored_size_bytes
			)
			SELECT now(), ?, ?, ?, ?, source_file, storage_backend, storage_ref,
			       sha256_hash, size_bytes, content_type, content_encoding, stored_size_bytes
			FROM document_store FINAL WHERE sbom_id = ?`,
			[]any{targetID, cluster, namespace, project, source.SBOMID}},
	}
	for _, stmt := range cloneStatements {
		if err := c.Conn.Exec(ctx, stmt.query, stmt.args...); err != nil {
			return "", fmt.Errorf("failed to clone %s for image: %w", stmt.table, err)
		}
	}

	if err := c.cloneCrypto(ctx, source.SBOMID, targetID, cluster, namespace, project); err != nil {
		return "", err
	}

	if err := c.cloneScopedVEX(ctx, source.SBOMID, targetID, cluster, namespace, project, true); err != nil {
		return "", err
	}

	if err := c.Conn.Exec(ctx, `
		INSERT INTO sboms (
			ingested_at, sbom_id, source_file, spdx_version, document_name, document_namespace,
			sha256_hash, creation_date, creator_tools, cluster, namespace, project,
			source_repo, source_ref, document_version, tags, parent, root_purl, supplier,
			origin, image_ref, image_digest, workload_kind, workload_name, workload_uid,
			producer_identifiers, quality_score, quality_flags, uploaded_by
		)
		SELECT now(), ?, source_file, spdx_version, document_name, document_namespace,
		       sha256_hash, creation_date, creator_tools, ?, ?, ?,
		       ?, ?, document_version, arraySort(arrayDistinct(?)),
		       ?, root_purl, supplier, ?,
		       if(? != '', ?, image_ref), if(? != '', ?, image_digest), ?, ?, ?, producer_identifiers, quality_score, quality_flags, ?
		FROM sboms FINAL WHERE sbom_id = ?`,
		targetID, cluster, namespace, project,
		sourceRepo, sourceRef, tags, parent,
		origin, imageRef, imageRef, effectiveDigest, effectiveDigest, workloadKind, workloadName, workloadUID, uploadedBy, source.SBOMID); err != nil {
		return "", fmt.Errorf("failed to commit cloned SBOM metadata: %w", err)
	}
	var targetExists uint64
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM sboms FINAL WHERE sbom_id = ?", targetID).Scan(&targetExists); err != nil {
		return "", fmt.Errorf("failed to verify cloned SBOM: %w", err)
	}
	if targetExists == 0 {
		return "", ErrImageNotFound
	}
	return targetID.String(), nil
}

func (c *Client) cloneCrypto(ctx context.Context, sourceID, targetID uuid.UUID, cluster, namespace, project string) error {
	var srcGen uuid.UUID
	var evidenceJSON string
	err := c.Conn.QueryRow(ctx, `
		SELECT argMax(generation, (ingested_at, generation)),
		       argMax(evidence_json, (ingested_at, generation))
		FROM crypto_documents
		WHERE sbom_id = ?
		GROUP BY sbom_id`, sourceID).Scan(&srcGen, &evidenceJSON)
	if err != nil {
		if isNoRows(err) {
			return nil
		}
		return fmt.Errorf("failed to query source crypto document: %w", err)
	}

	newGen := uuid.New()
	now := time.Now()
	if err := c.Conn.Exec(ctx, `
		INSERT INTO crypto_assets (
			ingested_at, sbom_id, generation, asset_index,
			cluster, namespace, project, name, asset_type, bom_ref, asset_json
		)
		SELECT ?, ?, ?, asset_index, ?, ?, ?, name, asset_type, bom_ref, asset_json
		FROM crypto_assets FINAL
		WHERE sbom_id = ? AND generation = ?`,
		now, targetID, newGen, cluster, namespace, project, sourceID, srcGen); err != nil {
		return fmt.Errorf("failed to clone crypto_assets: %w", err)
	}

	if err := c.Conn.Exec(ctx, `
		INSERT INTO crypto_documents (
			ingested_at, sbom_id, generation, cluster, namespace, project, evidence_json
		) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		now, targetID, newGen, cluster, namespace, project, evidenceJSON); err != nil {
		return fmt.Errorf("failed to clone crypto_documents: %w", err)
	}
	return nil
}

// CloneUploadedScopedVEX copies non-advisory VEX statements scoped to sourceID
// onto targetID when the parsing worker resolves a cross-replica content hash
// collision and generates advisory feed statements separately.
func (c *Client) CloneUploadedScopedVEX(ctx context.Context, sourceID, targetID uuid.UUID, cluster, namespace, project string) error {
	return c.cloneScopedVEX(ctx, sourceID, targetID, cluster, namespace, project, false)
}

func (c *Client) cloneScopedVEX(ctx context.Context, sourceID, targetID uuid.UUID, cluster, namespace, project string, includeFeed bool) error {
	query := "SELECT DISTINCT vex_id FROM vex_statements FINAL WHERE sbom_id = ?"
	if !includeFeed {
		query += " AND role != 'advisory-feed'"
	}
	rows, err := c.Conn.Query(ctx, query, sourceID.String())
	if err != nil {
		return fmt.Errorf("failed to query source VEX statements: %w", err)
	}
	var oldIDs []uuid.UUID
	for rows.Next() {
		var oldID uuid.UUID
		if err := rows.Scan(&oldID); err != nil {
			rows.Close()
			return fmt.Errorf("failed to scan source VEX statement: %w", err)
		}
		oldIDs = append(oldIDs, oldID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("failed to read source VEX statements: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("failed to close source VEX statements: %w", err)
	}
	for _, oldID := range oldIDs {
		newID := uuid.NewSHA1(targetID, oldID[:])
		if err := c.Conn.Exec(ctx, `
			INSERT INTO vex_statements (
				ingested_at, vex_id, document_id, source_file, sbom_id, product_ref,
				product_purl, vuln_id, status, justification, impact_statement,
				action_statement, action_statement_timestamp, vex_timestamp,
				author, role, tooling, status_notes,
				cluster, namespace, project
			)
			SELECT now(), ?, document_id, source_file, ?, product_ref, product_purl,
			       vuln_id, status, justification, impact_statement, action_statement,
			       action_statement_timestamp, vex_timestamp,
			       author, role, tooling, status_notes, ?, ?, ?
			FROM vex_statements FINAL WHERE vex_id = ? AND sbom_id = ?`,
			newID, targetID.String(), cluster, namespace, project, oldID, sourceID.String()); err != nil {
			return fmt.Errorf("failed to clone scoped VEX statement: %w", err)
		}
	}
	return nil
}

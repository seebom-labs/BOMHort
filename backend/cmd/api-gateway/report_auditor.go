package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"io"
	"log"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

type complianceQueryFunc func(ctx context.Context, f clickhouse.VulnFilter) ([]dto.LicenseComplianceItem, error)
type sbomInventoryQueryFunc func(ctx context.Context, f clickhouse.VulnFilter) ([]dto.SBOMListItem, error)
type lastRefreshFunc func(ctx context.Context) (time.Time, error)

var complianceCSVHeader = []string{
	"license_id", "category", "package_count", "sbom_count",
	"non_compliant_packages", "exempted_packages", "exemption_reason",
}

func complianceCSVRecord(item dto.LicenseComplianceItem) []string {
	rec := []string{
		item.LicenseID,
		item.Category,
		strconv.FormatUint(item.PackageCount, 10),
		strconv.Itoa(item.SBOMCount),
		strings.Join(item.NonCompliantPackages, ";"),
		strings.Join(item.ExemptedPackages, ";"),
		item.ExemptionReason,
	}
	for i := range rec {
		rec[i] = csvSafe(rec[i])
	}
	return rec
}

var sbomInventoryCSVHeader = []string{
	"sbom_id", "project", "document_name", "document_version",
	"source_file", "origin", "cluster", "namespace",
	"package_count", "vuln_count", "ingested_at",
}

func sbomInventoryCSVRecord(item dto.SBOMListItem) []string {
	rec := []string{
		item.SBOMID,
		item.Project,
		item.DocumentName,
		item.DocumentVersion,
		item.SourceFile,
		item.Origin,
		item.Cluster,
		item.Namespace,
		strconv.FormatUint(item.PackageCount, 10),
		strconv.FormatUint(item.VulnCount, 10),
		item.IngestedAt,
	}
	for i := range rec {
		rec[i] = csvSafe(rec[i])
	}
	return rec
}

func complianceReportHandler(filter vulnFilterFunc, query complianceQueryFunc, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !reportFormats[r.URL.Query().Get("format")] {
			writeError(w, http.StatusBadRequest, "Invalid format (expected csv)")
			return
		}
		f, status, msg := filter(r)
		if status != 0 {
			writeError(w, status, msg)
			return
		}
		items, err := query(r.Context(), f)
		if err != nil {
			log.Printf("ERROR: compliance report: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to export license compliance")
			return
		}

		filename := "bomhort-compliance-" + now().UTC().Format("2006-01-02") + ".csv"
		writeCSVHeaders(w, filename)
		cw := csv.NewWriter(w)
		_ = cw.Write(complianceCSVHeader)
		for _, item := range items {
			_ = cw.Write(complianceCSVRecord(item))
		}
		cw.Flush()
	}
}

func sbomInventoryReportHandler(filter vulnFilterFunc, query sbomInventoryQueryFunc, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !reportFormats[r.URL.Query().Get("format")] {
			writeError(w, http.StatusBadRequest, "Invalid format (expected csv)")
			return
		}
		f, status, msg := filter(r)
		if status != 0 {
			writeError(w, status, msg)
			return
		}
		items, err := query(r.Context(), f)
		if err != nil {
			log.Printf("ERROR: sbom inventory report: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to export SBOM inventory")
			return
		}

		filename := "bomhort-sbom-inventory-" + now().UTC().Format("2006-01-02") + ".csv"
		writeCSVHeaders(w, filename)
		cw := csv.NewWriter(w)
		_ = cw.Write(sbomInventoryCSVHeader)
		for _, item := range items {
			_ = cw.Write(sbomInventoryCSVRecord(item))
		}
		cw.Flush()
	}
}

func writeCSVHeaders(w http.ResponseWriter, filename string) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

type auditBundleManifest struct {
	GeneratedAt     string                  `json:"generated_at"`
	LastRefreshedAt string                  `json:"last_refreshed_at,omitempty"`
	Scope           string                  `json:"scope,omitempty"`
	Filters         auditBundleFilters      `json:"filters"`
	Files           []auditBundleFileDigest `json:"files"`
}

type auditBundleFilters struct {
	Clusters   []string `json:"clusters,omitempty"`
	Namespaces []string `json:"namespaces,omitempty"`
	Projects   []string `json:"projects,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Origin     string   `json:"origin,omitempty"`
}

type auditBundleFileDigest struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

func auditBundleReportHandler(
	filter vulnFilterFunc,
	streamVulns vulnerabilityStreamFunc,
	queryCompliance complianceQueryFunc,
	queryInventory sbomInventoryQueryFunc,
	lastRefresh lastRefreshFunc,
	now func() time.Time,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scope, ok := parseScope(r.URL.Query().Get("scope"))
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid scope (expected direct, transitive, root or unknown)")
			return
		}
		f, status, msg := filter(r)
		if status != 0 {
			writeError(w, status, msg)
			return
		}

		vulnRows, err := streamVulns(r.Context(), scope, f)
		if err != nil {
			log.Printf("ERROR: audit bundle vulnerabilities: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to build audit bundle")
			return
		}
		defer vulnRows.Close()

		complianceItems, err := queryCompliance(r.Context(), f)
		if err != nil {
			log.Printf("ERROR: audit bundle compliance: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to build audit bundle")
			return
		}
		inventoryItems, err := queryInventory(r.Context(), f)
		if err != nil {
			log.Printf("ERROR: audit bundle inventory: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to build audit bundle")
			return
		}

		var refreshedAt string
		if lastRefresh != nil {
			if ts, err := lastRefresh(r.Context()); err == nil && !ts.IsZero() && ts.Unix() > 0 {
				refreshedAt = ts.UTC().Format(time.RFC3339)
			}
		}

		ts := now().UTC()
		filename := "bomhort-audit-bundle-" + ts.Format("2006-01-02") + ".zip"
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)

		zw := zip.NewWriter(w)
		var digests []auditBundleFileDigest

		if d, err := writeZipCSV(zw, "vulnerabilities.csv", vulnerabilityCSVHeader, func(cw *csv.Writer) error {
			for vulnRows.Next() {
				if err := cw.Write(vulnerabilityCSVRecord(vulnRows.Item())); err != nil {
					return err
				}
			}
			return vulnRows.Err()
		}); err != nil {
			log.Printf("WARNING: audit bundle vulnerabilities write: %v", err)
			return
		} else {
			digests = append(digests, d)
		}

		if d, err := writeZipCSV(zw, "compliance.csv", complianceCSVHeader, func(cw *csv.Writer) error {
			for _, item := range complianceItems {
				if err := cw.Write(complianceCSVRecord(item)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			log.Printf("WARNING: audit bundle compliance write: %v", err)
			return
		} else {
			digests = append(digests, d)
		}

		if d, err := writeZipCSV(zw, "sbom-inventory.csv", sbomInventoryCSVHeader, func(cw *csv.Writer) error {
			for _, item := range inventoryItems {
				if err := cw.Write(sbomInventoryCSVRecord(item)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			log.Printf("WARNING: audit bundle inventory write: %v", err)
			return
		} else {
			digests = append(digests, d)
		}

		manifest := auditBundleManifest{
			GeneratedAt:     ts.Format(time.RFC3339),
			LastRefreshedAt: refreshedAt,
			Scope:           scope,
			Filters: auditBundleFilters{
				Clusters:   f.Clusters,
				Namespaces: f.Namespaces,
				Projects:   f.Projects,
				Tags:       f.Tags,
				Origin:     f.Origin,
			},
			Files: digests,
		}
		if manifestBytes, err := json.MarshalIndent(manifest, "", "  "); err == nil {
			if mw, err := zw.Create("manifest.json"); err == nil {
				_, _ = mw.Write(manifestBytes)
			}
		}
		_ = zw.Close()
	}
}

func writeZipCSV(zw *zip.Writer, name string, header []string, writeRows func(*csv.Writer) error) (auditBundleFileDigest, error) {
	entry, err := zw.Create(name)
	if err != nil {
		return auditBundleFileDigest{}, err
	}
	hw := sha256.New()
	cwCount := &countingWriter{w: io.MultiWriter(entry, hw)}
	cw := csv.NewWriter(cwCount)
	if err := cw.Write(header); err != nil {
		return auditBundleFileDigest{}, err
	}
	if err := writeRows(cw); err != nil {
		return auditBundleFileDigest{}, err
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return auditBundleFileDigest{}, err
	}
	return auditBundleFileDigest{
		Name:      name,
		SHA256:    hex.EncodeToString(hw.Sum(nil)),
		SizeBytes: cwCount.n,
	}, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

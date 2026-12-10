package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
)

type cryptoDocumentReader interface {
	QueryCryptoDocument(context.Context, string, uint64, uint64) (*clickhouse.CryptoDocument, error)
}

type cryptoProjectReader interface {
	QueryProjectCrypto(context.Context, string, string, uint64, uint64) (*clickhouse.CryptoProject, error)
}

type cryptoHistoryReader interface {
	QueryCryptoHistory(context.Context, string, uint64, uint64) (*clickhouse.CryptoHistory, error)
}

func cryptoHistoryHandler(reader cryptoHistoryReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if name == "" {
			writeError(w, http.StatusBadRequest, "Invalid project name")
			return
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		if page == 0 {
			page = 1
		}
		size := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		result, err := reader.QueryCryptoHistory(r.Context(), name, page, size)
		if err != nil {
			log.Printf("ERROR: crypto history %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch crypto history")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

type cryptoInventoryReader interface {
	QueryCryptoInventoryFiltered(context.Context, clickhouse.CryptoInventoryFilters, uint64, uint64) (*clickhouse.CryptoInventory, error)
}

type cryptoCoverageReader interface {
	QueryCryptoCoverageFiltered(context.Context, clickhouse.CryptoInventoryFilters) (*clickhouse.CryptoCoverage, error)
}

type cryptoCertificateReader interface {
	QueryCryptoCertificatesFiltered(context.Context, clickhouse.CryptoInventoryFilters, time.Time, uint64, uint64) (*clickhouse.CryptoInventory, error)
}

func cryptoCertificatesHandler(reader cryptoCertificateReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, ok := cryptoInventoryFilters(w, r)
		if !ok {
			return
		}
		if hasCryptoAssetFilters(filters) {
			writeError(w, http.StatusBadRequest, "Certificate endpoint does not accept asset filters")
			return
		}
		window := r.URL.Query().Get("expires_within")
		days := uint64(90)
		if window != "" {
			n, err := strconv.ParseUint(strings.TrimSuffix(window, "d"), 10, 32)
			if err != nil || !strings.HasSuffix(window, "d") || n > 36500 {
				writeError(w, http.StatusBadRequest, "Invalid certificate expiry window")
				return
			}
			days = n
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		if page == 0 {
			page = 1
		}
		size := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		cutoff := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
		result, err := reader.QueryCryptoCertificatesFiltered(r.Context(), filters, cutoff, page, size)
		if err != nil {
			log.Printf("ERROR: expiring crypto certificates: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch expiring certificates")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func cryptoFilters(w http.ResponseWriter, r *http.Request) (string, bool, bool) {
	class := r.URL.Query().Get("class")
	switch class {
	case "", "quantum_vulnerable", "quantum_reduced", "pqc", "hybrid", "unknown":
	default:
		writeError(w, http.StatusBadRequest, "Invalid crypto class")
		return "", false, false
	}
	historical := r.URL.Query().Get("historical")
	if historical != "" && historical != "true" && historical != "false" {
		writeError(w, http.StatusBadRequest, "Invalid historical value")
		return "", false, false
	}
	return class, historical == "true", true
}

func cryptoInventoryFilters(w http.ResponseWriter, r *http.Request) (clickhouse.CryptoInventoryFilters, bool) {
	class, historical, ok := cryptoFilters(w, r)
	if !ok {
		return clickhouse.CryptoInventoryFilters{}, false
	}
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	if utf8.RuneCountInString(search) > 200 {
		writeError(w, http.StatusBadRequest, "Crypto name search is too long")
		return clickhouse.CryptoInventoryFilters{}, false
	}
	values := make(map[string]string)
	for _, key := range []string{"primitive", "parameter_set", "protocol_version", "cert_issuer"} {
		value := strings.TrimSpace(r.URL.Query().Get(key))
		if utf8.RuneCountInString(value) > 200 {
			writeError(w, http.StatusBadRequest, "Crypto filter is too long")
			return clickhouse.CryptoInventoryFilters{}, false
		}
		values[key] = value
	}
	sort := r.URL.Query().Get("sort")
	if sort != "" && sort != "references" {
		writeError(w, http.StatusBadRequest, "Invalid crypto sort order")
		return clickhouse.CryptoInventoryFilters{}, false
	}
	suiteClass := r.URL.Query().Get("suite_class")
	switch suiteClass {
	case "", "quantum_vulnerable", "quantum_reduced", "pqc", "hybrid", "unresolved":
	default:
		writeError(w, http.StatusBadRequest, "Invalid suite class")
		return clickhouse.CryptoInventoryFilters{}, false
	}
	return clickhouse.CryptoInventoryFilters{
		Project: r.URL.Query().Get("project"), Version: r.URL.Query().Get("version"), Class: class, Historical: historical,
		Cluster: r.URL.Query().Get("cluster"), Namespace: r.URL.Query().Get("namespace"), Tag: r.URL.Query().Get("tag"), Search: search,
		Primitive: values["primitive"], ParameterSet: values["parameter_set"], ProtocolVersion: values["protocol_version"], CertIssuer: values["cert_issuer"],
		Sort: sort, SuiteClass: suiteClass,
	}, true
}

func hasCryptoAssetFilters(filters clickhouse.CryptoInventoryFilters) bool {
	return filters.Class != "" || filters.Search != "" || filters.Primitive != "" ||
		filters.ParameterSet != "" || filters.ProtocolVersion != "" || filters.CertIssuer != "" || filters.Sort != "" || filters.SuiteClass != ""
}

func cryptoCoverageHandler(reader cryptoCoverageReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, ok := cryptoInventoryFilters(w, r)
		if !ok {
			return
		}
		if hasCryptoAssetFilters(filters) {
			writeError(w, http.StatusBadRequest, "Coverage does not accept asset filters")
			return
		}
		result, err := reader.QueryCryptoCoverageFiltered(r.Context(), filters)
		if err != nil {
			log.Printf("ERROR: crypto coverage: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch crypto coverage")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func cryptoInventoryHandler(reader cryptoInventoryReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, ok := cryptoInventoryFilters(w, r)
		if !ok {
			return
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		if page == 0 {
			page = 1
		}
		size := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		result, err := reader.QueryCryptoInventoryFiltered(r.Context(), filters, page, size)
		if err != nil {
			log.Printf("ERROR: crypto inventory: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch crypto inventory")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func cryptoProjectHandler(reader cryptoProjectReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if name == "" {
			writeError(w, http.StatusBadRequest, "Invalid project name")
			return
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		if page == 0 {
			page = 1
		}
		size := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		result, err := reader.QueryProjectCrypto(r.Context(), name, r.URL.Query().Get("version"), page, size)
		if errors.Is(err, clickhouse.ErrSBOMNotFound) {
			writeError(w, http.StatusNotFound, "Project not found")
			return
		}
		if err != nil {
			log.Printf("ERROR: crypto project %s: %v", sanitizeLogParam(name), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch project crypto")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func cryptoDocumentHandler(reader cryptoDocumentReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !isValidUUID(id) {
			writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
			return
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		if page == 0 {
			page = 1
		}
		pageSize := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		result, err := reader.QueryCryptoDocument(r.Context(), id, page, pageSize)
		if errors.Is(err, clickhouse.ErrSBOMNotFound) {
			writeError(w, http.StatusNotFound, "SBOM not found")
			return
		}
		if err != nil {
			log.Printf("ERROR: crypto assets for %s: %v", sanitizeLogParam(id), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch crypto assets")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

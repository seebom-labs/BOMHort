package main

import (
	"context"
	"encoding/csv"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/cryptopolicy"
	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
)

type cryptoPolicyWatcher = rulesource.Watcher[*cryptopolicy.Policy]

func watchCryptoPolicy(ctx context.Context, opts rulesource.Options, interval time.Duration) (*cryptoPolicyWatcher, error) {
	source, err := rulesource.New(opts)
	if err != nil {
		return nil, err
	}
	rules := rulesource.NewWatcher(source, cryptopolicy.Parse)
	if _, err := rules.Refresh(ctx); err != nil {
		log.Printf("ERROR: crypto policy from %s: %v", rules.Current().Source, err)
	}
	go rules.Run(ctx, interval, nil)
	return rules, nil
}

type cryptoPolicyItem struct {
	clickhouse.CryptoInventoryItem
	Findings []cryptopolicy.Finding `json:"findings"`
}

type cryptoPolicyResponse struct {
	Data          []cryptoPolicyItem `json:"data"`
	Total         uint64             `json:"total"`
	Page          uint64             `json:"page"`
	PageSize      uint64             `json:"page_size"`
	PolicyPresent bool               `json:"policy_present"`
}

func registerCryptoMigrationReportRoute(mux *http.ServeMux, stream func(context.Context, clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error)) {
	mux.HandleFunc("GET /api/v1/reports/crypto-migration", cryptoMigrationReportHandler(stream))
}

func registerCryptoPolicyReportRoute(mux *http.ServeMux, stream func(context.Context, clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error), rules *cryptoPolicyWatcher) {
	mux.HandleFunc("GET /api/v1/reports/crypto-policy", cryptoPolicyReportHandler(stream, rules))
}

func requestCryptoPolicy(w http.ResponseWriter, rules *cryptoPolicyWatcher) (*cryptopolicy.Policy, bool, bool) {
	snapshot := rules.Current()
	if errors.Is(snapshot.Err, rulesource.ErrInvalid) {
		log.Printf("ERROR: invalid crypto policy: %v", snapshot.Err)
		writeError(w, http.StatusInternalServerError, "Invalid crypto policy configuration")
		return nil, false, false
	}
	if !snapshot.Ready {
		log.Printf("ERROR: crypto policy unavailable: %v", snapshot.Err)
		writeError(w, http.StatusServiceUnavailable, "Crypto policy is not available yet")
		return nil, false, false
	}
	return snapshot.Value, snapshot.Present, true
}

func cryptoPolicyHandler(reader cryptoInventoryReader, rules *cryptoPolicyWatcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, ok := cryptoInventoryFilters(w, r)
		if !ok {
			return
		}
		policy, present, ok := requestCryptoPolicy(w, rules)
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
			log.Printf("ERROR: crypto policy inventory: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to evaluate crypto policy")
			return
		}
		response := cryptoPolicyResponse{Data: make([]cryptoPolicyItem, 0, len(result.Data)), Total: result.Total, Page: result.Page, PageSize: result.PageSize, PolicyPresent: present}
		now := time.Now().UTC()
		for _, item := range result.Data {
			response.Data = append(response.Data, cryptoPolicyItem{
				CryptoInventoryItem: item,
				Findings:            policy.Evaluate(item.Asset, item.Project, item.Cluster, item.Namespace, item.SBOMID, now),
			})
		}
		writeJSON(w, http.StatusOK, response)
	}
}

func cryptoPolicyReportHandler(stream func(context.Context, clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error), rules *cryptoPolicyWatcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, ok := cryptoInventoryFilters(w, r)
		if !ok {
			return
		}
		policy, _, ok := requestCryptoPolicy(w, rules)
		if !ok {
			return
		}
		rows, err := stream(r.Context(), filters)
		if err != nil {
			log.Printf("ERROR: crypto policy report: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to export crypto policy")
			return
		}
		defer rows.Close()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="crypto-policy.csv"`)
		w.Header().Set("Cache-Control", "no-store")
		writer := csv.NewWriter(w)
		if err := writer.Write([]string{"project", "version", "sbom_id", "source_file", "cluster", "namespace", "asset_ref", "name", "asset_type", "rule_id", "status", "reason", "sunset"}); err != nil {
			log.Printf("WARNING: crypto policy report: %v", err)
			panic(http.ErrAbortHandler)
		}
		now, count := time.Now().UTC(), 0
		for rows.Next() {
			item := rows.Item()
			for _, finding := range policy.Evaluate(item.Asset, item.Project, item.Cluster, item.Namespace, item.SBOMID, now) {
				record := []string{item.Project, item.Version, item.SBOMID, item.SourceFile, item.Cluster, item.Namespace, item.Ref, item.Name, item.Properties.AssetType, finding.RuleID, finding.Status, finding.Reason, finding.Sunset}
				for i := range record {
					record[i] = csvSafe(record[i])
				}
				if err := writer.Write(record); err != nil {
					log.Printf("WARNING: crypto policy report: %v", err)
					panic(http.ErrAbortHandler)
				}
				count++
				if count%csvFlushEvery == 0 {
					writer.Flush()
					if err := writer.Error(); err != nil {
						log.Printf("WARNING: crypto policy report: %v", err)
						panic(http.ErrAbortHandler)
					}
				}
			}
		}
		if err := rows.Err(); err != nil {
			log.Printf("ERROR: crypto policy report truncated after %d rows: %v", count, err)
			panic(http.ErrAbortHandler)
		}
		writer.Flush()
		if err := writer.Error(); err != nil {
			log.Printf("WARNING: crypto policy report: %v", err)
			panic(http.ErrAbortHandler)
		}
	}
}

package main

import (
	"context"
	"encoding/csv"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/cbom"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
)

type cryptoInventoryRows interface {
	Next() bool
	Item() clickhouse.CryptoInventoryItem
	Err() error
	Close() error
}

func cryptoReportHandler(stream func(context.Context, clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error)) http.HandlerFunc {
	return cryptoCSVHandler(stream, false)
}

func cryptoMigrationReportHandler(stream func(context.Context, clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error)) http.HandlerFunc {
	return cryptoCSVHandler(stream, true)
}

func cryptoCSVHandler(stream func(context.Context, clickhouse.CryptoInventoryFilters) (cryptoInventoryRows, error), migration bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filters, ok := cryptoInventoryFilters(w, r)
		if !ok {
			return
		}
		rows, err := stream(r.Context(), filters)
		if err != nil {
			log.Printf("ERROR: crypto inventory report: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to export crypto inventory")
			return
		}
		defer rows.Close()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		filename, lastColumn := "crypto-inventory.csv", "used_by_refs"
		if migration {
			filename, lastColumn = "crypto-migration.csv", "review_action"
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
		w.Header().Set("Cache-Control", "no-store")
		writer := csv.NewWriter(w)
		header := []string{"project", "version", "sbom_id", "source_file", "cluster", "namespace", "asset_ref", "name", "asset_type", "quantum_class", lastColumn}
		if migration {
			header = append(header, "primitive", "parameter_set", "used_by_count")
		}
		header = append(header, "used_by_truncated")
		if err := writer.Write(header); err != nil {
			log.Printf("WARNING: crypto inventory report: %v", err)
			panic(http.ErrAbortHandler)
		}
		count := 0
		for rows.Next() {
			item := rows.Item()
			lastValue := strings.Join(item.UsedByRefs, ";")
			if migration {
				lastValue = "investigate declaration"
				switch item.QuantumClass {
				case cbom.QuantumVulnerable:
					lastValue = "assess quantum-vulnerable public-key dependency"
				case cbom.QuantumReduced:
					lastValue = "review quantum security margin; not a public-key break"
				case cbom.Hybrid:
					lastValue = "verify hybrid deployment and classical fallback"
				case cbom.PostQuantum:
					lastValue = "verify post-quantum deployment and configuration"
				}
			}
			record := []string{item.Project, item.Version, item.SBOMID, item.SourceFile, item.Cluster, item.Namespace,
				item.Ref, item.Name, item.Properties.AssetType, string(item.QuantumClass), lastValue}
			if migration {
				primitive, parameterSet := "", ""
				if algorithm := item.Properties.Algorithm; algorithm != nil {
					primitive, parameterSet = algorithm.Primitive, algorithm.ParameterSetIdentifier
				}
				record = append(record, primitive, parameterSet, strconv.Itoa(len(item.UsedByRefs)))
			}
			record = append(record, strconv.FormatBool(item.UsedByTruncated))
			for i := range record {
				record[i] = csvSafe(record[i])
			}
			if err := writer.Write(record); err != nil {
				log.Printf("WARNING: crypto inventory report: %v", err)
				panic(http.ErrAbortHandler)
			}
			count++
			if count%csvFlushEvery == 0 {
				writer.Flush()
				if err := writer.Error(); err != nil {
					log.Printf("WARNING: crypto inventory report: %v", err)
					panic(http.ErrAbortHandler)
				}
			}
		}
		if err := rows.Err(); err != nil {
			log.Printf("ERROR: crypto inventory report truncated after %d rows: %v", count, err)
			panic(http.ErrAbortHandler)
		}
		writer.Flush()
		if err := writer.Error(); err != nil {
			log.Printf("WARNING: crypto inventory report: %v", err)
			panic(http.ErrAbortHandler)
		}
	}
}

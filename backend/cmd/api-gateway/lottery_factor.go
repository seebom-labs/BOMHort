package main

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// lotteryFactorQuerier is the read side of the lottery factor endpoint
// (issue 82). *clickhouse.Client satisfies it.
type lotteryFactorQuerier interface {
	QueryLotteryFactor(ctx context.Context, threshold uint8, sortBy string) (*dto.LotteryFactorResponse, error)
}

// lotteryFactorHandler serves GET /api/v1/stats/lottery-factor.
// threshold (default 2) caps the lottery factor at or below which
// packages are listed; sort_by (default lottery_factor) selects the
// ordering. Both are validated here and never reach SQL as raw input.
func lotteryFactorHandler(q lotteryFactorQuerier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		threshold := uint8(2)
		if raw := strings.TrimSpace(r.URL.Query().Get("threshold")); raw != "" {
			v, err := strconv.ParseUint(raw, 10, 8)
			if err != nil || v < 1 || v > 5 {
				writeError(w, http.StatusBadRequest, "Invalid threshold (expected 1 to 5)")
				return
			}
			threshold = uint8(v)
		}

		sortBy := "lottery_factor"
		switch strings.TrimSpace(r.URL.Query().Get("sort_by")) {
		case "", "lottery_factor":
		case "used_by_projects", "last_commit":
			sortBy = strings.TrimSpace(r.URL.Query().Get("sort_by"))
		default:
			writeError(w, http.StatusBadRequest, "Invalid sort_by (expected lottery_factor, used_by_projects, or last_commit)")
			return
		}

		resp, err := q.QueryLotteryFactor(r.Context(), threshold, sortBy)
		if err != nil {
			logRequestErrorf(r, "ERROR: lottery factor: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch lottery factor data")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

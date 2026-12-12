package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
)

const invalidInternalFilterMsg = "Invalid internal filter (expected exclude or only)"

// parseInternalFilter validates the ?internal= query parameter on package and
// license endpoints (#514). Empty means no filter.
func parseInternalFilter(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", true
	case "exclude":
		return "exclude", true
	case "only":
		return "only", true
	default:
		return "", false
	}
}

func requestInternalComponents(w http.ResponseWriter, rules *license.InternalComponentsWatcher) (*license.InternalComponentIndex, bool) {
	if rules == nil {
		return nil, true
	}
	s := rules.Current()
	switch {
	case errors.Is(s.Err, rulesource.ErrInvalid):
		log.Printf("ERROR: internal components configuration: %v", s.Err)
		writeError(w, http.StatusInternalServerError, "Invalid internal components configuration")
		return nil, false
	case !s.Ready:
		log.Printf("ERROR: internal components not loaded yet: %v", s.Err)
		writeError(w, http.StatusServiceUnavailable, "Internal components configuration is not available yet")
		return nil, false
	}
	return s.Value, true
}

func internalComponentsHandler(rules *license.InternalComponentsWatcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idx, ok := requestInternalComponents(w, rules)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, idx.File())
	}
}

func watchInternalComponents(ctx context.Context, opts rulesource.Options, interval time.Duration) (*license.InternalComponentsWatcher, error) {
	rules, err := license.WatchInternalComponents(opts)
	if err != nil {
		return nil, err
	}
	if _, err := rules.Refresh(ctx); err != nil {
		log.Printf("ERROR: internal components from %s: %v", rules.Current().Source, err)
	}
	go rules.Run(ctx, interval, func(s rulesource.Snapshot[*license.InternalComponentIndex]) {
		log.Printf("Internal components reloaded from %s (%s, %d rules)", s.Source, s.Digest[:12], s.Value.Len())
	})
	return rules, nil
}

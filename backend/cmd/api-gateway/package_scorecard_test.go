package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func TestPackageScorecardHandler(t *testing.T) {
	const module = "github.com/gorilla/websocket"
	for _, tt := range []struct {
		name, query, wantName string
		queryErr              error
		status                int
	}{
		{"go module", "name=" + url.QueryEscape(module), module, nil, http.StatusOK},
		{"missing name", "", "", nil, http.StatusBadRequest},
		{"name too long", "name=" + strings.Repeat("a", maxPackageNameLen+1), "", nil, http.StatusBadRequest},
		{"query error", "name=x", "x", errors.New("boom"), http.StatusInternalServerError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var gotName string
			called := false
			h := packageScorecardHandler(func(_ context.Context, name string) (*dto.PackageScorecardResponse, error) {
				called, gotName = true, name
				if tt.queryErr != nil {
					return nil, tt.queryErr
				}
				return &dto.PackageScorecardResponse{PackageName: name, Status: dto.ScorecardOK, Repo: "gorilla/websocket", Score: 3.9, Checks: []dto.ScorecardCheck{}}, nil
			})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/packages/scorecard?"+tt.query, nil))
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tt.status, rec.Body)
			}
			if tt.status == http.StatusBadRequest {
				if called {
					t.Fatal("an invalid request reached the query")
				}
				return
			}
			if gotName != tt.wantName {
				t.Fatalf("name = %q, want %q", gotName, tt.wantName)
			}
			if tt.status != http.StatusOK {
				return
			}
			var got dto.PackageScorecardResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("decoding %q: %v", rec.Body, err)
			}
			if got.Status != dto.ScorecardOK || got.Repo != "gorilla/websocket" || got.Score != 3.9 {
				t.Fatalf("body = %+v", got)
			}
		})
	}
}

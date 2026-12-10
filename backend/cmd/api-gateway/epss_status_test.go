package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

type fakeEPSSStatus struct {
	resp *dto.EPSSStatusResponse
	err  error
}

func (f fakeEPSSStatus) QueryEPSSStatus(context.Context) (*dto.EPSSStatusResponse, error) {
	return f.resp, f.err
}

func TestEPSSStatusHandler(t *testing.T) {
	want := dto.EPSSStatusResponse{
		State: "sync_failed", ScoreDate: "2026-12-09", ModelVersion: "v2026.06.15", ScoreCount: 423977,
		LastResult: "failed", LastAttemptAt: "2026-12-10T06:00:00Z", LastSuccessAt: "2026-12-09T06:00:00Z",
		LastError: "fetch: index download: HTTP 503",
	}
	rec := httptest.NewRecorder()
	epssStatusHandler(fakeEPSSStatus{resp: &want}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/epss/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var got dto.EPSSStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}

	rec = httptest.NewRecorder()
	epssStatusHandler(fakeEPSSStatus{err: errors.New("clickhouse unreachable")}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/epss/status", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("error status %d, want 500", rec.Code)
	}
}

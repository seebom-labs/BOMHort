package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCryptoPolicyReportRouteRegistered(t *testing.T) {
	mux := http.NewServeMux()
	registerCryptoPolicyReportRoute(mux, nil, nil)
	_, pattern := mux.Handler(httptest.NewRequest(http.MethodGet, "/api/v1/reports/crypto-policy", nil))
	if pattern != "GET /api/v1/reports/crypto-policy" {
		t.Fatalf("route pattern = %q", pattern)
	}
}

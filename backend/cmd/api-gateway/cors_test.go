package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/config"
)

func TestCorsMiddleware_AllowMethods_ScopedToUploadRoute(t *testing.T) {
	h := corsMiddleware(&config.Config{CORSAllowedOrigins: "*"}, okHandler())

	tests := []struct {
		path        string
		wantMethods string
	}{
		{"/api/v1/sboms", "GET, HEAD, OPTIONS"},
		{"/api/v1/stats/dashboard", "GET, HEAD, OPTIONS"},
		{"/api/v1/sboms/c8734994-df7a-4ec6-8964-b8166c303115/evidence", "GET, POST, OPTIONS"},
		{uploadPath, "GET, POST, OPTIONS"},
		{"/api/v1/sboms/c8734994-df7a-4ec6-8964-b8166c303115", "GET, HEAD, PATCH, OPTIONS"},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodOptions, tc.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if got := rec.Header().Get("Access-Control-Allow-Methods"); got != tc.wantMethods {
				t.Errorf("Access-Control-Allow-Methods for %s = %q, want %q", tc.path, got, tc.wantMethods)
			}
		})
	}
}

func TestCorsMiddleware_ConfigurableMethods(t *testing.T) {
	cfg := &config.Config{
		CORSAllowedOrigins: "*",
		CORSAllowedMethods: "GET, POST, PATCH, DELETE, OPTIONS",
	}
	h := corsMiddleware(cfg, okHandler())

	for _, path := range []string{"/api/v1/sboms", uploadPath, "/api/v1/sboms/c8734994-df7a-4ec6-8964-b8166c303115"} {
		req := httptest.NewRequest(http.MethodOptions, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "GET, POST, PATCH, DELETE, OPTIONS" {
			t.Errorf("Access-Control-Allow-Methods for %s = %q, want overridden methods", path, got)
		}
	}
}

func TestCorsMiddleware_ConfigurableHeaders(t *testing.T) {
	// Default headers
	hDefault := corsMiddleware(&config.Config{CORSAllowedOrigins: "*"}, okHandler())
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/sboms", nil)
	rec := httptest.NewRecorder()
	hDefault.ServeHTTP(rec, req)
	wantDefaultHeaders := "Content-Type, Authorization, X-Service-Token, X-API-Key, X-Filename, X-Evidence-Ref, X-Request-ID"
	if got := rec.Header().Get("Access-Control-Allow-Headers"); got != wantDefaultHeaders {
		t.Errorf("default headers = %q, want %q", got, wantDefaultHeaders)
	}

	// Custom headers
	cfgCustom := &config.Config{
		CORSAllowedOrigins: "*",
		CORSAllowedHeaders: "Authorization, Content-Type, X-Custom-Header",
	}
	hCustom := corsMiddleware(cfgCustom, okHandler())
	recCustom := httptest.NewRecorder()
	hCustom.ServeHTTP(recCustom, req)
	if got := recCustom.Header().Get("Access-Control-Allow-Headers"); got != "Authorization, Content-Type, X-Custom-Header" {
		t.Errorf("custom headers = %q, want %q", got, "Authorization, Content-Type, X-Custom-Header")
	}
}

func TestCorsMiddleware_Credentials_AllowedWithSpecificOrigin(t *testing.T) {
	cfg := &config.Config{
		CORSAllowedOrigins:   "https://dashboard.example.com, https://admin.internal",
		CORSAllowCredentials: true,
	}
	h := corsMiddleware(cfg, okHandler())

	// Matched origin gets credentials header and Vary: Origin
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sboms", nil)
	req.Header.Set("Origin", "https://dashboard.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://dashboard.example.com" {
		t.Errorf("Access-Control-Allow-Origin = %q, want https://dashboard.example.com", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Errorf("Access-Control-Allow-Credentials = %q, want true", got)
	}
	if got := rec.Header().Get("Vary"); got != "Origin" {
		t.Errorf("Vary = %q, want Origin", got)
	}

	// Unmatched origin does not get origin or credentials header
	reqUnmatched := httptest.NewRequest(http.MethodGet, "/api/v1/sboms", nil)
	reqUnmatched.Header.Set("Origin", "https://unauthorized.evil.com")
	recUnmatched := httptest.NewRecorder()
	h.ServeHTTP(recUnmatched, reqUnmatched)

	if got := recUnmatched.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("Access-Control-Allow-Origin = %q for unauthorized origin, want empty", got)
	}
	if got := recUnmatched.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Errorf("Access-Control-Allow-Credentials = %q for unauthorized origin, want empty", got)
	}
}

func TestCorsMiddleware_Credentials_DisallowedWithWildcardOrigin(t *testing.T) {
	// W3C CORS specification forbids credentials when origin is wildcard "*"
	cfg := &config.Config{
		CORSAllowedOrigins:   "*",
		CORSAllowCredentials: true,
	}
	h := corsMiddleware(cfg, okHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/sboms", nil)
	req.Header.Set("Origin", "https://dashboard.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Access-Control-Allow-Origin = %q, want *", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Errorf("Access-Control-Allow-Credentials = %q with wildcard origin, want empty", got)
	}
}

func TestCorsMiddleware_ConfigurableMaxAge(t *testing.T) {
	// Default max-age is 86400 (when cfg is nil or has default 86400 from config.Load)
	hNil := corsMiddleware(nil, okHandler())
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/sboms", nil)
	recNil := httptest.NewRecorder()
	hNil.ServeHTTP(recNil, req)
	if got := recNil.Header().Get("Access-Control-Max-Age"); got != "86400" {
		t.Errorf("nil cfg max-age = %q, want 86400", got)
	}

	hDefault := corsMiddleware(&config.Config{CORSAllowedOrigins: "*", CORSMaxAge: 86400}, okHandler())
	recDefault := httptest.NewRecorder()
	hDefault.ServeHTTP(recDefault, req)
	if got := recDefault.Header().Get("Access-Control-Max-Age"); got != "86400" {
		t.Errorf("default max-age = %q, want 86400", got)
	}

	// Custom max-age
	hCustom := corsMiddleware(&config.Config{CORSAllowedOrigins: "*", CORSMaxAge: 3600}, okHandler())
	recCustom := httptest.NewRecorder()
	hCustom.ServeHTTP(recCustom, req)
	if got := recCustom.Header().Get("Access-Control-Max-Age"); got != "3600" {
		t.Errorf("custom max-age = %q, want 3600", got)
	}

	// Max-age 0 disables preflight caching per W3C specification
	hZero := corsMiddleware(&config.Config{CORSAllowedOrigins: "*", CORSMaxAge: 0}, okHandler())
	recZero := httptest.NewRecorder()
	hZero.ServeHTTP(recZero, req)
	if got := recZero.Header().Get("Access-Control-Max-Age"); got != "0" {
		t.Errorf("max-age 0 = %q, want 0", got)
	}
}

func TestCorsMiddleware_MethodsNormalization(t *testing.T) {
	cfg := &config.Config{
		CORSAllowedOrigins: "*",
		CORSAllowedMethods: "get, patch, options",
	}
	h := corsMiddleware(cfg, okHandler())
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/sboms", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "GET, PATCH, OPTIONS" {
		t.Errorf("Access-Control-Allow-Methods = %q, want 'GET, PATCH, OPTIONS'", got)
	}
}

func TestIsSBOMPatchPath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"valid UUID", "/api/v1/sboms/c8734994-df7a-4ec6-8964-b8166c303115", true},
		{"valid UUID uppercase", "/api/v1/sboms/C8734994-DF7A-4EC6-8964-B8166C303115", true},
		{"non-UUID string", "/api/v1/sboms/not-a-uuid", false},
		{"URN UUID format", "/api/v1/sboms/urn:uuid:c8734994-df7a-4ec6-8964-b8166c303115", false},
		{"unhyphenated hex UUID", "/api/v1/sboms/c8734994df7a4ec68964b8166c303115", false},
		{"deeper subpath foo", "/api/v1/sboms/c8734994-df7a-4ec6-8964-b8166c303115/foo", false},
		{"deeper subpath evidence", "/api/v1/sboms/c8734994-df7a-4ec6-8964-b8166c303115/evidence", false},
		{"collection path without ID", "/api/v1/sboms", false},
		{"collection path trailing slash", "/api/v1/sboms/", false},
		{"different prefix", "/other/v1/sboms/c8734994-df7a-4ec6-8964-b8166c303115", false},
		{"different version", "/api/v2/sboms/c8734994-df7a-4ec6-8964-b8166c303115", false},
		{"empty string", "", false},
		{"root path", "/", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isSBOMPatchPath(tc.path); got != tc.want {
				t.Errorf("isSBOMPatchPath(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestCorsMiddleware_PreflightOptions(t *testing.T) {
	cfg := &config.Config{
		CORSAllowedOrigins:   "https://app.example.com",
		CORSAllowedMethods:   "GET, POST, OPTIONS",
		CORSAllowedHeaders:   "Content-Type, Authorization",
		CORSAllowCredentials: true,
		CORSMaxAge:           7200,
	}
	calledNext := false
	nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calledNext = true
	})

	h := corsMiddleware(cfg, nextHandler)
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/sboms", nil)
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Errorf("status = %d, want 204 No Content for OPTIONS preflight", rec.Code)
	}
	if calledNext {
		t.Error("preflight OPTIONS must not call next handler")
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Errorf("Access-Control-Allow-Origin = %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "GET, POST, OPTIONS" {
		t.Errorf("Access-Control-Allow-Methods = %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Headers"); got != "Content-Type, Authorization" {
		t.Errorf("Access-Control-Allow-Headers = %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Errorf("Access-Control-Allow-Credentials = %q", got)
	}
	if got := rec.Header().Get("Access-Control-Max-Age"); got != "7200" {
		t.Errorf("Access-Control-Max-Age = %q", got)
	}
}
func TestCorsMiddlewareAllowsAndExposesRequestIDCrossOrigin(t *testing.T) {
	h := loggingAndRequestIDMiddleware(corsMiddleware(&config.Config{CORSAllowedOrigins: "https://ui.example"}, okHandler()))

	preflight := httptest.NewRequest(http.MethodOptions, "/api/v1/stats/dashboard", nil)
	preflight.Header.Set("Origin", "https://ui.example")
	preflight.Header.Set("Access-Control-Request-Method", "GET")
	preflight.Header.Set("Access-Control-Request-Headers", "X-Request-ID")
	preflightRec := httptest.NewRecorder()
	h.ServeHTTP(preflightRec, preflight)
	if got := preflightRec.Header().Get("Access-Control-Allow-Origin"); got != "https://ui.example" {
		t.Fatalf("Access-Control-Allow-Origin = %q", got)
	}
	if got := strings.ToLower(preflightRec.Header().Get("Access-Control-Allow-Headers")); !strings.Contains(got, "x-request-id") {
		t.Fatalf("preflight allow headers omit X-Request-ID: %q", got)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/stats/dashboard", nil)
	request.Header.Set("Origin", "https://ui.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, request)
	if got := strings.ToLower(rec.Header().Get("Access-Control-Expose-Headers")); !strings.Contains(got, "x-request-id") {
		t.Fatalf("response expose headers omit X-Request-ID: %q", got)
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Fatal("response did not include X-Request-ID")
	}
}

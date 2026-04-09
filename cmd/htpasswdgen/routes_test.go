package main

import (
	"bytes"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"htpasswd-generator/internal/api"
	"htpasswd-generator/internal/buildinfo"
	"htpasswd-generator/internal/web"
)

func newComposedHandler(t *testing.T) http.Handler {
	t.Helper()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	shared := make(chan struct{}, 2)

	webCfg := web.Config{
		ListenAddr:        ":0",
		MaxBodyBytes:      8 * 1024,
		BcryptCost:        10,
		SHA2Rounds:        5000,
		RateRPS:           100,
		RateBurst:         100,
		HashConcurrency:   2,
		HashSemaphore:     shared,
		CookieSecure:      false,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		ShutdownTimeout:   5 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	webApp, err := web.New(logger, webCfg)
	if err != nil {
		t.Fatalf("web.New returned error: %v", err)
	}

	apiCfg := api.Config{
		ListenAddr:        ":0",
		MaxBodyBytes:      8 * 1024,
		BcryptCost:        10,
		SHA2Rounds:        5000,
		HashConcurrency:   2,
		HashSemaphore:     shared,
		AllowedOrigins:    nil,
		LogLevel:          slog.LevelInfo,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		ShutdownTimeout:   5 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	apiApp, err := api.New(logger, apiCfg)
	if err != nil {
		t.Fatalf("api.New returned error: %v", err)
	}

	return composeRoutes(webApp.Routes(), apiApp.Routes())
}

func TestComposeRoutesServesHTMLIndex(t *testing.T) {
	t.Parallel()

	handler := newComposedHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if contentType := rec.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/html;") {
		t.Fatalf("expected HTML content type, got %q", contentType)
	}
}

func TestComposeRoutesServesAPIGenerate(t *testing.T) {
	t.Parallel()

	handler := newComposedHandler(t)
	body := []byte(`{"username":"alice","password":"secret","algorithm":"bcrypt","bcrypt_cost":10}`)
	req := httptest.NewRequest(http.MethodPost, api.GeneratePath, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if contentType := rec.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "application/json;") {
		t.Fatalf("expected JSON content type, got %q", contentType)
	}
	if !strings.Contains(rec.Body.String(), `"username":"alice"`) {
		t.Fatalf("expected username in JSON response, got %q", rec.Body.String())
	}
}

func TestComposeRoutesServesAPIMultipartGenerate(t *testing.T) {
	t.Parallel()

	handler := newComposedHandler(t)

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("username", "alice"); err != nil {
		t.Fatalf("WriteField returned error: %v", err)
	}
	if err := writer.WriteField("password", "secret"); err != nil {
		t.Fatalf("WriteField returned error: %v", err)
	}
	if err := writer.WriteField("algorithm", "apr1"); err != nil {
		t.Fatalf("WriteField returned error: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("writer.Close returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, api.GeneratePath, bytes.NewReader(body.Bytes()))
	req.Header.Set("Content-Type", writer.FormDataContentType())
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d with body %q", rec.Code, rec.Body.String())
	}
	if contentType := rec.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "application/json;") {
		t.Fatalf("expected JSON content type, got %q", contentType)
	}
	if !strings.Contains(rec.Body.String(), `"username":"alice"`) {
		t.Fatalf("expected username in JSON response, got %q", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"algorithm":"apr1"`) {
		t.Fatalf("expected algorithm in JSON response, got %q", rec.Body.String())
	}
}

func TestComposeRoutesServesAPIOptions(t *testing.T) {
	t.Parallel()

	handler := newComposedHandler(t)
	req := httptest.NewRequest(http.MethodOptions, api.GeneratePath, nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}

func TestComposeRoutesServesAPIHealthz(t *testing.T) {
	t.Parallel()

	handler := newComposedHandler(t)
	req := httptest.NewRequest(http.MethodGet, api.HealthzPath, nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if contentType := rec.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "application/json;") {
		t.Fatalf("expected JSON content type, got %q", contentType)
	}
	want := `{"status":"ok","version":"` + buildinfo.Version + `"}`
	if strings.TrimSpace(rec.Body.String()) != want {
		t.Fatalf("expected JSON health response %q, got %q", want, rec.Body.String())
	}
}

func TestComposeRoutesDoesNotFallThroughForUnknownAPIPath(t *testing.T) {
	t.Parallel()

	handler := newComposedHandler(t)
	req := httptest.NewRequest(http.MethodGet, api.RoutePrefix+"does-not-exist", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "<!DOCTYPE html>") {
		t.Fatalf("expected API-side 404, got HTML body %q", rec.Body.String())
	}
}

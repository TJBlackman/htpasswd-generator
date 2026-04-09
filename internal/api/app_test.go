package api

import (
	"bytes"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"htpasswd-generator/internal/buildinfo"
	"htpasswd-generator/internal/htpasswd"
)

func newTestApp(t *testing.T, cfg Config) *App {
	t.Helper()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app, err := New(logger, cfg)
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	return app
}

func testConfig() Config {
	return Config{
		ListenAddr:        ":0",
		MaxBodyBytes:      8 * 1024,
		BcryptCost:        10,
		SHA2Rounds:        5000,
		HashConcurrency:   2,
		AllowedOrigins:    nil,
		LogLevel:          slog.LevelInfo,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		ShutdownTimeout:   5 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

func TestNewUsesProvidedHashSemaphore(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	shared := make(chan struct{}, 1)
	cfg.HashSemaphore = shared

	app := newTestApp(t, cfg)

	if app.hashSem != shared {
		t.Fatal("expected app to use provided hash semaphore")
	}
}

func TestHealthzIncludesVersion(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d with body %q", rec.Code, rec.Body.String())
	}
	if contentType := rec.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "application/json;") {
		t.Fatalf("expected JSON content type, got %q", contentType)
	}
	want := `{"status":"ok","version":"` + buildinfo.Version + `"}`
	if strings.TrimSpace(rec.Body.String()) != want {
		t.Fatalf("expected JSON health response %q, got %q", want, rec.Body.String())
	}
}

func TestGenerateAcceptsJSON(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())

	var gotPassword string
	var gotOptions htpasswd.Options
	app.generateLine = func(username string, password []byte, options htpasswd.Options) (string, error) {
		if username != "alice" {
			t.Fatalf("expected trimmed username, got %q", username)
		}
		gotPassword = string(password)
		gotOptions = options
		return "alice:test-hash", nil
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/htpasswd", strings.NewReader(`{"username":" alice ","password":"secret","algorithm":" bcrypt ","bcrypt_cost":11}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d with body %q", rec.Code, rec.Body.String())
	}
	if gotPassword != "secret" {
		t.Fatalf("expected password to be forwarded, got %q", gotPassword)
	}
	if gotOptions.Algorithm != htpasswd.AlgBcrypt {
		t.Fatalf("expected bcrypt algorithm, got %q", gotOptions.Algorithm)
	}
	if gotOptions.BcryptCost != 11 {
		t.Fatalf("expected bcrypt cost override 11, got %d", gotOptions.BcryptCost)
	}
	if !strings.Contains(rec.Body.String(), `"line":"alice:test-hash"`) {
		t.Fatalf("expected JSON success body, got %q", rec.Body.String())
	}
}

func TestGenerateAcceptsURLEncodedForm(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())

	var gotOptions htpasswd.Options
	app.generateLine = func(username string, password []byte, options htpasswd.Options) (string, error) {
		if username != "alice" {
			t.Fatalf("expected username alice, got %q", username)
		}
		if string(password) != "secret" {
			t.Fatalf("expected password secret, got %q", string(password))
		}
		gotOptions = options
		return "alice:apr1-hash", nil
	}

	values := url.Values{
		"username":  {" alice "},
		"password":  {"secret"},
		"algorithm": {" apr1 "},
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/htpasswd", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d with body %q", rec.Code, rec.Body.String())
	}
	if gotOptions.Algorithm != htpasswd.AlgAPR1 {
		t.Fatalf("expected apr1 algorithm, got %q", gotOptions.Algorithm)
	}
	if !strings.Contains(rec.Body.String(), `"algorithm":"apr1"`) {
		t.Fatalf("expected apr1 in JSON response, got %q", rec.Body.String())
	}
}

func TestGenerateAcceptsMultipartFormData(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())

	var gotOptions htpasswd.Options
	app.generateLine = func(username string, password []byte, options htpasswd.Options) (string, error) {
		if username != "alice" {
			t.Fatalf("expected username alice, got %q", username)
		}
		if string(password) != "secret" {
			t.Fatalf("expected password secret, got %q", string(password))
		}
		gotOptions = options
		return "alice:bcrypt-hash", nil
	}

	req := newMultipartRequest(t, map[string]string{
		"username":    " alice ",
		"password":    "secret",
		"algorithm":   " bcrypt ",
		"bcrypt_cost": "12",
	}, "", "", nil)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d with body %q", rec.Code, rec.Body.String())
	}
	if gotOptions.Algorithm != htpasswd.AlgBcrypt {
		t.Fatalf("expected bcrypt algorithm, got %q", gotOptions.Algorithm)
	}
	if gotOptions.BcryptCost != 12 {
		t.Fatalf("expected bcrypt cost override 12, got %d", gotOptions.BcryptCost)
	}
}

func TestGenerateAcceptsMultipartSHA2RoundsOverride(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())

	var gotOptions htpasswd.Options
	app.generateLine = func(username string, password []byte, options htpasswd.Options) (string, error) {
		gotOptions = options
		return "alice:sha256-hash", nil
	}

	req := newMultipartRequest(t, map[string]string{
		"username":    "alice",
		"password":    "secret",
		"algorithm":   "sha256c",
		"sha2_rounds": "7000",
	}, "", "", nil)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d with body %q", rec.Code, rec.Body.String())
	}
	if gotOptions.Algorithm != htpasswd.AlgSHA256C {
		t.Fatalf("expected sha256c algorithm, got %q", gotOptions.Algorithm)
	}
	if gotOptions.SHA2Rounds != 7000 {
		t.Fatalf("expected sha2 rounds override 7000, got %d", gotOptions.SHA2Rounds)
	}
}

func TestGenerateRejectsMultipartInvalidInteger(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())

	req := newMultipartRequest(t, map[string]string{
		"username":    "alice",
		"password":    "secret",
		"algorithm":   "bcrypt",
		"bcrypt_cost": "not-an-int",
	}, "", "", nil)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d with body %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "bcrypt_cost must be an integer") {
		t.Fatalf("expected integer validation error, got %q", rec.Body.String())
	}
}

func TestGenerateRejectsMultipartFileUpload(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())

	req := newMultipartRequest(t, map[string]string{
		"username":  "alice",
		"password":  "secret",
		"algorithm": "bcrypt",
	}, "payload", "secret.txt", []byte("classified"))
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d with body %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "file uploads are not supported") {
		t.Fatalf("expected file upload error, got %q", rec.Body.String())
	}
}

func TestGenerateRejectsUnsupportedMediaType(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())

	req := httptest.NewRequest(http.MethodPost, "/v1/htpasswd", strings.NewReader("username=alice"))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d with body %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "multipart/form-data") {
		t.Fatalf("expected multipart support in error message, got %q", rec.Body.String())
	}
}

func TestGenerateRejectsOversizedMultipartBody(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.MaxBodyBytes = 128
	app := newTestApp(t, cfg)

	req := newMultipartRequest(t, map[string]string{
		"username":  "alice",
		"password":  strings.Repeat("x", 256),
		"algorithm": "bcrypt",
	}, "", "", nil)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d with body %q", rec.Code, rec.Body.String())
	}
}

func newMultipartRequest(t *testing.T, fields map[string]string, fileField string, fileName string, fileContent []byte) *http.Request {
	t.Helper()

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)

	for key, value := range fields {
		if err := writer.WriteField(key, value); err != nil {
			t.Fatalf("WriteField returned error: %v", err)
		}
	}

	if fileField != "" {
		part, err := writer.CreateFormFile(fileField, fileName)
		if err != nil {
			t.Fatalf("CreateFormFile returned error: %v", err)
		}
		if _, err := part.Write(fileContent); err != nil {
			t.Fatalf("part.Write returned error: %v", err)
		}
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("writer.Close returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/htpasswd", bytes.NewReader(body.Bytes()))
	req.Header.Set("Content-Type", writer.FormDataContentType())
	return req
}

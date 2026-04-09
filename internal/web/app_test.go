package web

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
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
		RateRPS:           100,
		RateBurst:         100,
		HashConcurrency:   2,
		CookieSecure:      false,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		ShutdownTimeout:   5 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

func TestGetIndexSetsCSRFCookie(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "csrf_token" {
		t.Fatal("expected csrf_token cookie to be set")
	}

	body := rec.Body.String()
	if !strings.Contains(body, cookies[0].Value) {
		t.Fatal("expected CSRF token to be rendered into the form")
	}
}

func TestGetIndexUsesExpectedDefaults(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, `id="username" name="username" type="text" autocomplete="username" value=""`) {
		t.Fatal("expected blank username by default")
	}
	if !strings.Contains(body, `name="algorithm" value="bcrypt"`) || !strings.Contains(body, `value="bcrypt" data-hint="Portable, adaptive, and the best default for Apache htpasswd files." data-settings="bcrypt" checked`) {
		t.Fatal("expected bcrypt to be selected by default")
	}
	if !strings.Contains(body, `id="bcrypt_cost" name="bcrypt_cost" type="number" min="4" max="17" value="10"`) {
		t.Fatal("expected bcrypt cost default to be 10")
	}
	if !strings.Contains(body, `id="sha2_rounds" name="sha2_rounds" type="number" min="1000" max="999999999" value="5000"`) {
		t.Fatal("expected sha2 rounds default to be 5000")
	}
}

func TestGetIndexPrefillsValidQueryParams(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	req := httptest.NewRequest(
		http.MethodGet,
		"/?username=alice&algorithm=sha512c&bcrypt_cost=12&sha2_rounds=7000",
		nil,
	)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, `id="username" name="username" type="text" autocomplete="username" value="alice"`) {
		t.Fatal("expected username to be prefilled from query params")
	}
	if !strings.Contains(body, `value="sha512c" data-hint="Platform-dependent crypt() compatibility with a stronger SHA-crypt variant." data-settings="sha2" checked`) {
		t.Fatal("expected sha512c to be selected from query params")
	}
	if !strings.Contains(body, `id="bcrypt_cost" name="bcrypt_cost" type="number" min="4" max="17" value="12"`) {
		t.Fatal("expected bcrypt cost to be prefilled from query params")
	}
	if !strings.Contains(body, `id="sha2_rounds" name="sha2_rounds" type="number" min="1000" max="999999999" value="7000"`) {
		t.Fatal("expected sha2 rounds to be prefilled from query params")
	}
}

func TestGetIndexFallsBackForInvalidQueryParams(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	req := httptest.NewRequest(
		http.MethodGet,
		"/?username=alice&algorithm=nope&bcrypt_cost=99&sha2_rounds=12",
		nil,
	)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, `id="username" name="username" type="text" autocomplete="username" value="alice"`) {
		t.Fatal("expected username to remain populated")
	}
	if !strings.Contains(body, `value="bcrypt" data-hint="Portable, adaptive, and the best default for Apache htpasswd files." data-settings="bcrypt" checked`) {
		t.Fatal("expected invalid algorithm to fall back to bcrypt")
	}
	if !strings.Contains(body, `id="bcrypt_cost" name="bcrypt_cost" type="number" min="4" max="17" value="10"`) {
		t.Fatal("expected invalid bcrypt cost to fall back to 10")
	}
	if !strings.Contains(body, `id="sha2_rounds" name="sha2_rounds" type="number" min="1000" max="999999999" value="5000"`) {
		t.Fatal("expected invalid sha2 rounds to fall back to 5000")
	}
}

func TestPostRequiresCSRF(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{
		"username": {"alice"},
		"password": {"secret"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
}

func TestPostGeneratesResult(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	handler := app.Routes()

	getReq := httptest.NewRequest(http.MethodGet, "/", nil)
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)

	cookie := getRec.Result().Cookies()[0]
	if !strings.Contains(getRec.Body.String(), cookie.Value) {
		t.Fatal("GET response did not contain rendered CSRF token")
	}

	postReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{
		"username":    {"alice"},
		"password":    {"secret"},
		"algorithm":   {"bcrypt"},
		"bcrypt_cost": {"10"},
		"sha2_rounds": {"5000"},
		"csrf_token":  {cookie.Value},
	}.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.RemoteAddr = "127.0.0.1:1234"
	postReq.AddCookie(cookie)
	postRec := httptest.NewRecorder()

	handler.ServeHTTP(postRec, postReq)

	if postRec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", postRec.Code)
	}
	if got := postRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected no-store cache control, got %q", got)
	}
	if !strings.Contains(postRec.Body.String(), "alice:$2a$10$") {
		t.Fatalf("expected generated bcrypt line in response body, got %q", postRec.Body.String())
	}
	if strings.Contains(postRec.Body.String(), "secret") {
		t.Fatal("password should not be echoed back in response")
	}
}

func TestRateLimit(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.RateRPS = 1
	cfg.RateBurst = 1
	app := newTestApp(t, cfg)
	handler := app.Routes()

	first := httptest.NewRequest(http.MethodGet, "/", nil)
	first.RemoteAddr = "127.0.0.1:9999"
	firstRec := httptest.NewRecorder()
	handler.ServeHTTP(firstRec, first)
	if firstRec.Code != http.StatusOK {
		t.Fatalf("expected first request to pass, got %d", firstRec.Code)
	}

	second := httptest.NewRequest(http.MethodGet, "/", nil)
	second.RemoteAddr = "127.0.0.1:9999"
	secondRec := httptest.NewRecorder()
	handler.ServeHTTP(secondRec, second)
	if secondRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected second request to be rate-limited, got %d", secondRec.Code)
	}
}

func TestCrossOriginProtectionRejectsUnsafePost(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("username=alice"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Origin", "https://example.net")
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", rec.Code)
	}
}

func TestMaxBodyBytes(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.MaxBodyBytes = 32
	app := newTestApp(t, cfg)

	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{
		"username": {"alice"},
		"password": {strings.Repeat("x", 128)},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized body, got %d", rec.Code)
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

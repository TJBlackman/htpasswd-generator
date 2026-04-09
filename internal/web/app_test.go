package web

import (
	"io"
	"log/slog"
	"mime"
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

func contentTypeMatches(header string, allowed ...string) bool {
	mediaType, _, err := mime.ParseMediaType(header)
	if err != nil {
		return false
	}

	for _, candidate := range allowed {
		if mediaType == candidate {
			return true
		}
	}

	return false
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

func TestStaticStyleServesCSSContentType(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	req := httptest.NewRequest(http.MethodGet, "/static/style.css", nil)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if contentType := rec.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/css") {
		t.Fatalf("expected CSS content type, got %q", contentType)
	}
}

func TestStaticAppServesJavaScriptContentType(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	req := httptest.NewRequest(http.MethodGet, "/static/app.js", nil)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if contentType := rec.Header().Get("Content-Type"); !contentTypeMatches(contentType, "text/javascript", "application/javascript") {
		t.Fatalf("expected JavaScript content type, got %q", contentType)
	}
}

func TestFaviconReturnsNoContent(t *testing.T) {
	t.Parallel()

	app := newTestApp(t, testConfig())
	req := httptest.NewRequest(http.MethodGet, "/favicon.ico", nil)
	rec := httptest.NewRecorder()

	app.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("expected empty body, got %q", rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=86400" {
		t.Fatalf("expected favicon cache header, got %q", got)
	}
	if strings.Contains(rec.Body.String(), "<!doctype html>") {
		t.Fatal("favicon should not render the HTML page")
	}
}

func TestInitialPageLoadKeepsStaticAssetsAvailable(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.RateRPS = 1
	cfg.RateBurst = 1
	app := newTestApp(t, cfg)
	handler := app.Routes()

	requests := []struct {
		name       string
		path       string
		wantStatus int
		wantTypes  []string
	}{
		{name: "index", path: "/", wantStatus: http.StatusOK, wantTypes: []string{"text/html"}},
		{name: "favicon", path: "/favicon.ico", wantStatus: http.StatusNoContent},
		{name: "style", path: "/static/style.css", wantStatus: http.StatusOK, wantTypes: []string{"text/css"}},
		{name: "script", path: "/static/app.js", wantStatus: http.StatusOK, wantTypes: []string{"text/javascript", "application/javascript"}},
	}

	for _, tc := range requests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.RemoteAddr = "127.0.0.1:8123"
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("expected %d for %s, got %d", tc.wantStatus, tc.path, rec.Code)
			}
			if len(tc.wantTypes) > 0 {
				if contentType := rec.Header().Get("Content-Type"); !contentTypeMatches(contentType, tc.wantTypes...) {
					t.Fatalf("expected one of %q, got %q", tc.wantTypes, contentType)
				}
			}
		})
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

func TestRateLimitOnlyAppliesToPostRoot(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.RateRPS = 1
	cfg.RateBurst = 1
	app := newTestApp(t, cfg)
	handler := app.Routes()

	for i := range 2 {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "127.0.0.1:9999"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected GET / request %d to pass, got %d", i+1, rec.Code)
		}
	}

	for i := range 2 {
		req := httptest.NewRequest(http.MethodGet, "/static/style.css", nil)
		req.RemoteAddr = "127.0.0.1:9999"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected GET /static/style.css request %d to pass, got %d", i+1, rec.Code)
		}
	}

	getReq := httptest.NewRequest(http.MethodGet, "/", nil)
	getReq.RemoteAddr = "127.0.0.1:9999"
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)

	cookie := getRec.Result().Cookies()[0]
	firstPost := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{
		"username":    {"alice"},
		"password":    {"secret"},
		"algorithm":   {"bcrypt"},
		"bcrypt_cost": {"10"},
		"sha2_rounds": {"5000"},
		"csrf_token":  {cookie.Value},
	}.Encode()))
	firstPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	firstPost.RemoteAddr = "127.0.0.1:9999"
	firstPost.AddCookie(cookie)
	firstRec := httptest.NewRecorder()
	handler.ServeHTTP(firstRec, firstPost)
	if firstRec.Code != http.StatusOK {
		t.Fatalf("expected first POST / to pass, got %d", firstRec.Code)
	}

	secondPost := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{
		"username":    {"alice"},
		"password":    {"secret"},
		"algorithm":   {"bcrypt"},
		"bcrypt_cost": {"10"},
		"sha2_rounds": {"5000"},
		"csrf_token":  {cookie.Value},
	}.Encode()))
	secondPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	secondPost.RemoteAddr = "127.0.0.1:9999"
	secondPost.AddCookie(cookie)
	secondRec := httptest.NewRecorder()
	handler.ServeHTTP(secondRec, secondPost)
	if secondRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected second POST / to be rate-limited, got %d", secondRec.Code)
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

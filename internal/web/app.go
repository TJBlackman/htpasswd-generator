package web

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"htpasswd-generator/internal/htpasswd"
)

//go:embed templates/*.html static/*
var assets embed.FS

type Config struct {
	ListenAddr        string
	MaxBodyBytes      int64
	BcryptCost        int
	SHA2Rounds        int
	RateRPS           rate.Limit
	RateBurst         int
	HashConcurrency   int
	HashSemaphore     chan struct{}
	CookieSecure      bool
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
	MaxHeaderBytes    int
}

type App struct {
	cfg        Config
	log        *slog.Logger
	templates  *template.Template
	static     http.Handler
	hashSem    chan struct{}
	limiters   map[string]*visitorLimiter
	limitersMu sync.Mutex
}

type visitorLimiter struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type AlgorithmOption struct {
	Value string
	Label string
	Hint  string
}

type PageData struct {
	Algorithms        []AlgorithmOption
	SelectedAlgorithm string
	Username          string
	BcryptCost        int
	SHA2Rounds        int
	ResultLine        string
	Error             string
	CSRFToken         string
}

var algorithmOptions = []AlgorithmOption{
	{Value: string(htpasswd.AlgBcrypt), Label: "bcrypt", Hint: "Portable, adaptive, and the best default for Apache htpasswd files."},
	{Value: string(htpasswd.AlgAPR1), Label: "APR1", Hint: "Compatibility mode for older setups that still expect $apr1$ hashes."},
	{Value: string(htpasswd.AlgSHA1), Label: "SHA-1", Hint: "Legacy and unsalted. Only use when you have to match an existing system."},
	{Value: string(htpasswd.AlgSHA256C), Label: "SHA-256", Hint: "Platform-dependent crypt() compatibility; confirm your Apache target supports it."},
	{Value: string(htpasswd.AlgSHA512C), Label: "SHA-512", Hint: "Platform-dependent crypt() compatibility with a stronger SHA-crypt variant."},
}

func LoadConfigFromEnv() (Config, error) {
	cfg := Config{
		ListenAddr:        ":8080",
		MaxBodyBytes:      8 * 1024,
		BcryptCost:        htpasswd.DefaultBcryptCost,
		SHA2Rounds:        htpasswd.DefaultSHA2Rounds,
		RateRPS:           rate.Limit(1),
		RateBurst:         3,
		HashConcurrency:   2,
		CookieSecure:      true,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		ShutdownTimeout:   5 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	cfg.ListenAddr = envString("LISTEN_ADDR", cfg.ListenAddr)
	cfg.MaxBodyBytes = envInt64("MAX_BODY_BYTES", cfg.MaxBodyBytes)
	cfg.BcryptCost = envInt("BCRYPT_COST", cfg.BcryptCost)
	cfg.SHA2Rounds = envInt("SHA2_ROUNDS", cfg.SHA2Rounds)
	cfg.RateRPS = rate.Limit(envFloat64("RATE_RPS", float64(cfg.RateRPS)))
	cfg.RateBurst = envInt("RATE_BURST", cfg.RateBurst)
	cfg.HashConcurrency = envInt("HASH_CONCURRENCY", cfg.HashConcurrency)
	cfg.CookieSecure = envBool("COOKIE_SECURE", cfg.CookieSecure)

	if cfg.MaxBodyBytes <= 0 {
		return Config{}, errors.New("MAX_BODY_BYTES must be greater than zero")
	}
	if cfg.RateRPS <= 0 {
		return Config{}, errors.New("RATE_RPS must be greater than zero")
	}
	if cfg.RateBurst <= 0 {
		return Config{}, errors.New("RATE_BURST must be greater than zero")
	}
	if cfg.HashConcurrency <= 0 {
		return Config{}, errors.New("HASH_CONCURRENCY must be greater than zero")
	}
	if err := htpasswd.ValidateOptions(htpasswd.Options{
		Algorithm:  htpasswd.AlgBcrypt,
		BcryptCost: cfg.BcryptCost,
	}); err != nil {
		return Config{}, err
	}
	if err := htpasswd.ValidateOptions(htpasswd.Options{
		Algorithm:  htpasswd.AlgSHA256C,
		SHA2Rounds: cfg.SHA2Rounds,
	}); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func New(logger *slog.Logger, cfg Config) (*App, error) {
	templates, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}

	staticFS, err := fs.Sub(assets, "static")
	if err != nil {
		return nil, fmt.Errorf("load static assets: %w", err)
	}

	hashSem := cfg.HashSemaphore
	if hashSem == nil {
		hashSem = make(chan struct{}, cfg.HashConcurrency)
	}

	return &App{
		cfg:       cfg,
		log:       logger,
		templates: templates,
		static:    http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))),
		hashSem:   hashSem,
		limiters:  make(map[string]*visitorLimiter),
	}, nil
}

func (a *App) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/static/", a.static)
	mux.HandleFunc("/healthz", a.handleHealthz)
	mux.HandleFunc("/", a.handleIndex)

	cop := http.NewCrossOriginProtection()

	handler := cop.Handler(mux)
	handler = a.limitBody(handler)
	handler = a.rateLimit(handler)
	handler = a.securityHeaders(handler)
	handler = a.recoverPanic(handler)

	return handler
}

func (a *App) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (a *App) handleIndex(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		data := a.pageDataFromQuery(r.URL.Query())
		data.CSRFToken = a.ensureCSRFCookie(w, r)
		a.render(w, http.StatusOK, data)
	case http.MethodPost:
		a.handleGenerate(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) handleGenerate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		data := a.defaultPageData()
		data.Error = "Invalid form submission."
		data.CSRFToken = a.ensureCSRFCookie(w, r)
		a.render(w, http.StatusBadRequest, data)
		return
	}

	if !a.validCSRF(r) {
		data := a.pageDataFromForm(r)
		data.Error = "CSRF validation failed. Refresh the page and try again."
		data.CSRFToken = a.ensureCSRFCookie(w, r)
		a.render(w, http.StatusForbidden, data)
		return
	}

	data := a.pageDataFromForm(r)
	password := []byte(r.PostFormValue("password"))
	defer zeroBytes(password)

	if err := htpasswd.ValidateUsername(data.Username); err != nil {
		data.Error = err.Error()
		data.CSRFToken = a.ensureCSRFCookie(w, r)
		a.render(w, http.StatusBadRequest, data)
		return
	}

	options := htpasswd.Options{
		Algorithm:  htpasswd.Algorithm(data.SelectedAlgorithm),
		BcryptCost: data.BcryptCost,
		SHA2Rounds: data.SHA2Rounds,
	}

	select {
	case a.hashSem <- struct{}{}:
		defer func() { <-a.hashSem }()
	default:
		data.Error = "Server is busy hashing requests. Try again in a moment."
		data.CSRFToken = a.ensureCSRFCookie(w, r)
		a.render(w, http.StatusTooManyRequests, data)
		return
	}

	line, err := htpasswd.GenerateLine(data.Username, password, options)
	if err != nil {
		data.Error = humanizeHashError(err)
		data.CSRFToken = a.ensureCSRFCookie(w, r)
		a.render(w, http.StatusBadRequest, data)
		return
	}

	data.ResultLine = line
	data.CSRFToken = a.ensureCSRFCookie(w, r)
	a.render(w, http.StatusOK, data)
}

func (a *App) render(w http.ResponseWriter, status int, data PageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)

	if err := a.templates.ExecuteTemplate(w, "index.html", data); err != nil {
		a.log.Error("render failed", "err", err)
	}
}

func (a *App) defaultPageData() PageData {
	return PageData{
		Algorithms:        algorithmOptions,
		SelectedAlgorithm: string(htpasswd.AlgBcrypt),
		BcryptCost:        htpasswd.DefaultBcryptCost,
		SHA2Rounds:        htpasswd.DefaultSHA2Rounds,
	}
}

func (a *App) pageDataFromQuery(values url.Values) PageData {
	return a.pageDataFromValues(values, false)
}

func (a *App) pageDataFromForm(r *http.Request) PageData {
	return a.pageDataFromValues(r.Form, true)
}

func (a *App) pageDataFromValues(values url.Values, trimUsername bool) PageData {
	data := a.defaultPageData()

	username := values.Get("username")
	if trimUsername {
		username = strings.TrimSpace(username)
	}
	data.Username = username

	if algorithm := strings.TrimSpace(values.Get("algorithm")); isSupportedAlgorithm(algorithm) {
		data.SelectedAlgorithm = algorithm
	}
	if cost, ok := parseBoundedInt(values.Get("bcrypt_cost"), htpasswd.MinBcryptCost, htpasswd.MaxBcryptCost); ok {
		data.BcryptCost = cost
	}
	if rounds, ok := parseBoundedInt(values.Get("sha2_rounds"), htpasswd.MinSHA2Rounds, htpasswd.MaxSHA2Rounds); ok {
		data.SHA2Rounds = rounds
	}

	return data
}

func isSupportedAlgorithm(value string) bool {
	for _, option := range algorithmOptions {
		if option.Value == value {
			return true
		}
	}
	return false
}

func parseBoundedInt(raw string, min int, max int) (int, bool) {
	parsed, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || parsed < min || parsed > max {
		return 0, false
	}
	return parsed, true
}

func (a *App) ensureCSRFCookie(w http.ResponseWriter, r *http.Request) string {
	if cookie, err := r.Cookie("csrf_token"); err == nil && cookie.Value != "" {
		return cookie.Value
	}

	token := randomToken()
	http.SetCookie(w, &http.Cookie{
		Name:     "csrf_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
	return token
}

func (a *App) validCSRF(r *http.Request) bool {
	cookie, err := r.Cookie("csrf_token")
	if err != nil || cookie.Value == "" {
		return false
	}

	formToken := r.PostFormValue("csrf_token")
	if formToken == "" {
		return false
	}

	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(formToken)) == 1
}

func randomToken() string {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func humanizeHashError(err error) string {
	switch {
	case errors.Is(err, htpasswd.ErrUnsupportedAlgorithm):
		return "Choose a supported hash algorithm."
	case errors.Is(err, htpasswd.ErrPasswordRequired):
		return "Password is required."
	default:
		return err.Error()
	}
}

func (a *App) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				a.log.Error("panic recovered", "panic", recovered)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (a *App) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), microphone=(), payment=(), usb=()")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (a *App) limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, a.cfg.MaxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		limiter := a.getVisitorLimiter(ip)
		if !limiter.Allow() {
			if strings.HasPrefix(r.URL.Path, "/static/") {
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}

			data := a.pageDataFromForm(r)
			data.Error = "Rate limit exceeded. Try again shortly."
			data.CSRFToken = a.ensureCSRFCookie(w, r)
			a.render(w, http.StatusTooManyRequests, data)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) getVisitorLimiter(ip string) *rate.Limiter {
	now := time.Now()

	a.limitersMu.Lock()
	defer a.limitersMu.Unlock()

	for key, item := range a.limiters {
		if now.Sub(item.lastSeen) > 10*time.Minute {
			delete(a.limiters, key)
		}
	}

	if item, ok := a.limiters[ip]; ok {
		item.lastSeen = now
		return item.limiter
	}

	limiter := rate.NewLimiter(a.cfg.RateRPS, a.cfg.RateBurst)
	a.limiters[ip] = &visitorLimiter{limiter: limiter, lastSeen: now}
	return limiter
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		if r.RemoteAddr == "" {
			return "unknown"
		}
		return r.RemoteAddr
	}
	return host
}

func envString(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envInt(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}

	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt64(key string, fallback int64) int64 {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}

	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func envFloat64(key string, fallback float64) float64 {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}

	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func envBool(key string, fallback bool) bool {
	value := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if value == "" {
		return fallback
	}

	switch value {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

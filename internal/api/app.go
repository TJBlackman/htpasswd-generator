package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"htpasswd-generator/internal/buildinfo"
	"htpasswd-generator/internal/htpasswd"
)

const maxCORSAgeSeconds = "600"

const (
	RoutePrefix  = "/api/v1/"
	HealthzPath  = "/api/v1/healthz"
	GeneratePath = "/api/v1/htpasswd"
)

type App struct {
	cfg            Config
	log            *slog.Logger
	hashSem        chan struct{}
	allowedOrigins map[string]struct{}
	generateLine   func(string, []byte, htpasswd.Options) (string, error)
	handler        http.Handler
}

type generateRequest struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	Algorithm  string `json:"algorithm"`
	BcryptCost *int   `json:"bcrypt_cost"`
	SHA2Rounds *int   `json:"sha2_rounds"`
}

type generateResponse struct {
	Line      string `json:"line"`
	Username  string `json:"username"`
	Algorithm string `json:"algorithm"`
}

type healthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

type errorEnvelope struct {
	Error apiError `json:"error"`
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func New(logger *slog.Logger, cfg Config) (*App, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	app := &App{
		cfg:            cfg,
		log:            logger,
		allowedOrigins: make(map[string]struct{}, len(cfg.AllowedOrigins)),
		generateLine:   htpasswd.GenerateLine,
	}
	if cfg.HashSemaphore != nil {
		app.hashSem = cfg.HashSemaphore
	} else {
		app.hashSem = make(chan struct{}, cfg.HashConcurrency)
	}
	for _, origin := range cfg.AllowedOrigins {
		app.allowedOrigins[origin] = struct{}{}
	}
	app.handler = app.routes()
	return app, nil
}

func (a *App) Routes() http.Handler {
	return a.handler
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(HealthzPath, a.handleHealthz)
	mux.HandleFunc(GeneratePath, a.handleGenerate)

	handler := http.Handler(mux)
	handler = a.limitBody(handler)
	handler = a.cors(handler)
	handler = a.recoverPanic(handler)
	return handler
}

func (a *App) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	writeJSON(w, http.StatusOK, healthResponse{
		Status:  "ok",
		Version: buildinfo.Version,
	})
}

func (a *App) handleGenerate(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodOptions:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", strings.Join([]string{http.MethodPost, http.MethodOptions}, ", "))
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	reqBody, err := decodeGenerateRequest(r, a.cfg.MaxBodyBytes)
	if err != nil {
		switch {
		case isBodyTooLarge(err):
			writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds the maximum allowed size")
		case errors.Is(err, errUnsupportedMediaType):
			writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "content type must be application/json, application/x-www-form-urlencoded, or multipart/form-data")
		default:
			writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		}
		return
	}

	password := []byte(reqBody.Password)
	defer zeroBytes(password)

	options, err := a.buildOptions(reqBody)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	if err := htpasswd.ValidateUsername(reqBody.Username); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := htpasswd.ValidatePassword(password, options.Algorithm); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	select {
	case a.hashSem <- struct{}{}:
		defer func() { <-a.hashSem }()
	default:
		writeJSONError(w, http.StatusTooManyRequests, "too_many_requests", "server is busy hashing requests; try again shortly")
		return
	}

	line, err := a.generateLine(reqBody.Username, password, options)
	if err != nil {
		status, code, message := mapGenerateError(err)
		writeJSONError(w, status, code, message)
		return
	}

	writeJSON(w, http.StatusOK, generateResponse{
		Line:      line,
		Username:  reqBody.Username,
		Algorithm: string(options.Algorithm),
	})
}

func (a *App) buildOptions(req generateRequest) (htpasswd.Options, error) {
	algorithm := strings.TrimSpace(req.Algorithm)
	if algorithm == "" {
		return htpasswd.Options{}, errors.New("algorithm is required")
	}

	options := htpasswd.Options{
		Algorithm:  htpasswd.Algorithm(algorithm),
		BcryptCost: a.cfg.BcryptCost,
		SHA2Rounds: a.cfg.SHA2Rounds,
	}
	if req.BcryptCost != nil {
		options.BcryptCost = *req.BcryptCost
	}
	if req.SHA2Rounds != nil {
		options.SHA2Rounds = *req.SHA2Rounds
	}
	if err := htpasswd.ValidateOptions(options); err != nil {
		return htpasswd.Options{}, err
	}
	return options, nil
}

var errUnsupportedMediaType = errors.New("unsupported media type")

func decodeGenerateRequest(r *http.Request, multipartMaxMemory int64) (generateRequest, error) {
	contentType := strings.TrimSpace(r.Header.Get("Content-Type"))
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return generateRequest{}, fmt.Errorf("invalid Content-Type header: %w", err)
	}

	switch mediaType {
	case "application/json":
		return decodeJSONRequest(r)
	case "application/x-www-form-urlencoded":
		return decodeFormRequest(r)
	case "multipart/form-data":
		return decodeMultipartFormRequest(r, multipartMaxMemory)
	default:
		return generateRequest{}, errUnsupportedMediaType
	}
}

func decodeJSONRequest(r *http.Request) (generateRequest, error) {
	var reqBody generateRequest

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&reqBody); err != nil {
		switch {
		case errors.Is(err, io.EOF):
			return generateRequest{}, errors.New("request body is required")
		case isBodyTooLarge(err):
			return generateRequest{}, err
		default:
			return generateRequest{}, fmt.Errorf("request body must be valid JSON: %w", err)
		}
	}

	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return generateRequest{}, errors.New("request body must contain a single JSON object")
		}
		return generateRequest{}, fmt.Errorf("request body must be valid JSON: %w", err)
	}

	reqBody.Username = strings.TrimSpace(reqBody.Username)
	reqBody.Algorithm = strings.TrimSpace(reqBody.Algorithm)
	return reqBody, nil
}

func decodeFormRequest(r *http.Request) (generateRequest, error) {
	if err := r.ParseForm(); err != nil {
		if isBodyTooLarge(err) {
			return generateRequest{}, err
		}
		return generateRequest{}, fmt.Errorf("request body must be valid form data: %w", err)
	}

	return decodeFormValues(r.Form)
}

func decodeMultipartFormRequest(r *http.Request, maxMemory int64) (generateRequest, error) {
	if err := r.ParseMultipartForm(maxMemory); err != nil {
		if isBodyTooLarge(err) {
			return generateRequest{}, err
		}
		return generateRequest{}, fmt.Errorf("request body must be valid form data: %w", err)
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()

		for _, files := range r.MultipartForm.File {
			if len(files) > 0 {
				return generateRequest{}, errors.New("file uploads are not supported")
			}
		}
	}

	return decodeFormValues(r.Form)
}

func decodeFormValues(values url.Values) (generateRequest, error) {
	bcryptCost, err := optionalFormInt(values.Get("bcrypt_cost"), "bcrypt_cost")
	if err != nil {
		return generateRequest{}, err
	}
	sha2Rounds, err := optionalFormInt(values.Get("sha2_rounds"), "sha2_rounds")
	if err != nil {
		return generateRequest{}, err
	}

	return generateRequest{
		Username:   strings.TrimSpace(values.Get("username")),
		Password:   values.Get("password"),
		Algorithm:  strings.TrimSpace(values.Get("algorithm")),
		BcryptCost: bcryptCost,
		SHA2Rounds: sha2Rounds,
	}, nil
}

func optionalFormInt(raw string, field string) (*int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}

	parsed, err := strconv.Atoi(raw)
	if err != nil {
		return nil, fmt.Errorf("%s must be an integer", field)
	}
	return &parsed, nil
}

func mapGenerateError(err error) (int, string, string) {
	switch {
	case errors.Is(err, htpasswd.ErrUnsupportedAlgorithm):
		return http.StatusBadRequest, "invalid_request", err.Error()
	case errors.Is(err, htpasswd.ErrPasswordRequired):
		return http.StatusBadRequest, "invalid_request", err.Error()
	default:
		return http.StatusBadRequest, "invalid_request", err.Error()
	}
}

func (a *App) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				a.log.Error("panic recovered", "panic", recovered)
				writeJSONError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			}
		}()

		next.ServeHTTP(w, r)
	})
}

func (a *App) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			w.Header().Add("Vary", "Origin")
			if _, ok := a.allowedOrigins[origin]; ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				if r.Method == http.MethodOptions && r.URL.Path == GeneratePath {
					w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
					w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
					w.Header().Set("Access-Control-Max-Age", maxCORSAgeSeconds)
				}
			}
		}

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

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		http.Error(w, `{"error":{"code":"internal_error","message":"internal server error"}}`, http.StatusInternalServerError)
	}
}

func writeJSONError(w http.ResponseWriter, status int, code string, message string) {
	writeJSON(w, status, errorEnvelope{
		Error: apiError{
			Code:    code,
			Message: message,
		},
	})
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func isBodyTooLarge(err error) bool {
	var maxBytesErr *http.MaxBytesError
	return errors.As(err, &maxBytesErr)
}

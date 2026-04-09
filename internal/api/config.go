package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"htpasswd-generator/internal/htpasswd"
)

type Config struct {
	ListenAddr        string
	MaxBodyBytes      int64
	BcryptCost        int
	SHA2Rounds        int
	HashConcurrency   int
	HashSemaphore     chan struct{}
	AllowedOrigins    []string
	LogLevel          slog.Level
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
	MaxHeaderBytes    int
}

func LoadConfigFromEnv() (Config, error) {
	cfg := Config{
		ListenAddr:        ":8080",
		MaxBodyBytes:      32 * 1024,
		BcryptCost:        htpasswd.DefaultBcryptCost,
		SHA2Rounds:        htpasswd.DefaultSHA2Rounds,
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

	cfg.ListenAddr = envString("LISTEN_ADDR", cfg.ListenAddr)
	cfg.MaxBodyBytes = envInt64("MAX_BODY_BYTES", cfg.MaxBodyBytes)
	cfg.BcryptCost = envInt("BCRYPT_COST", cfg.BcryptCost)
	cfg.SHA2Rounds = envInt("SHA2_ROUNDS", cfg.SHA2Rounds)
	cfg.HashConcurrency = envInt("HASH_CONCURRENCY", cfg.HashConcurrency)

	allowedOrigins, err := parseAllowedOrigins(os.Getenv("ALLOWED_ORIGINS"))
	if err != nil {
		return Config{}, err
	}
	cfg.AllowedOrigins = allowedOrigins

	logLevel, err := parseLogLevel(envString("LOG_LEVEL", "INFO"))
	if err != nil {
		return Config{}, err
	}
	cfg.LogLevel = logLevel

	if cfg.MaxBodyBytes <= 0 {
		return Config{}, errors.New("MAX_BODY_BYTES must be greater than zero")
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

func parseAllowedOrigins(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}

	seen := make(map[string]struct{})
	origins := make([]string, 0)
	for _, part := range strings.Split(raw, ",") {
		origin := strings.TrimSpace(part)
		if origin == "" {
			continue
		}

		parsed, err := url.Parse(origin)
		if err != nil {
			return nil, fmt.Errorf("invalid ALLOWED_ORIGINS entry %q: %w", origin, err)
		}
		if parsed.Scheme == "" || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("invalid ALLOWED_ORIGINS entry %q: must be a full origin including scheme", origin)
		}
		if _, ok := seen[origin]; ok {
			continue
		}

		seen[origin] = struct{}{}
		origins = append(origins, origin)
	}

	return origins, nil
}

func parseLogLevel(raw string) (slog.Level, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(strings.TrimSpace(raw))); err != nil {
		return 0, fmt.Errorf("invalid LOG_LEVEL: %w", err)
	}
	return level, nil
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

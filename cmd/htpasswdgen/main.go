package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"htpasswd-generator/internal/api"
	"htpasswd-generator/internal/buildinfo"
	"htpasswd-generator/internal/web"
)

func main() {
	bootstrapLogger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	bootstrapLogger.Info("build metadata", "version", buildinfo.Version, "commit", buildinfo.Commit, "build_time", buildinfo.BuildTime)

	if err := loadDefaultDotEnv(); err != nil {
		bootstrapLogger.Error("failed to load .env", "err", err)
		os.Exit(1)
	}

	cfg, err := web.LoadConfigFromEnv()
	if err != nil {
		bootstrapLogger.Error("invalid configuration", "err", err)
		os.Exit(1)
	}

	apiCfg, err := api.LoadConfigFromEnv()
	if err != nil {
		bootstrapLogger.Error("invalid API configuration", "err", err)
		os.Exit(1)
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: apiCfg.LogLevel}))

	sharedHashSemaphore := make(chan struct{}, cfg.HashConcurrency)
	cfg.HashSemaphore = sharedHashSemaphore
	apiCfg.HashSemaphore = sharedHashSemaphore

	webApp, err := web.New(logger, cfg)
	if err != nil {
		logger.Error("failed to initialize web app", "err", err)
		os.Exit(1)
	}

	apiApp, err := api.New(logger, apiCfg)
	if err != nil {
		logger.Error("failed to initialize API app", "err", err)
		os.Exit(1)
	}

	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           composeRoutes(webApp.Routes(), apiApp.Routes()),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", cfg.ListenAddr)
		errCh <- server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()

		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("shutdown failed", "err", err)
			os.Exit(1)
		}
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server failed", "err", err)
			os.Exit(1)
		}
	}
}

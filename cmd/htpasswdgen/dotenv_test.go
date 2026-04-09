package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"htpasswd-generator/internal/web"
)

func TestLoadDefaultDotEnvMissingFile(t *testing.T) {
	tempDir := t.TempDir()
	chdirForTest(t, tempDir)

	key := "DOTENV_MISSING_FILE_SHOULD_STAY_UNSET"
	if _, ok := os.LookupEnv(key); ok {
		t.Fatalf("%s unexpectedly set before test", key)
	}

	if err := loadDefaultDotEnv(); err != nil {
		t.Fatalf("loadDefaultDotEnv returned error: %v", err)
	}

	if _, ok := os.LookupEnv(key); ok {
		t.Fatalf("%s should remain unset when .env is missing", key)
	}
}

func TestLoadDefaultDotEnvPopulatesConfigDefaults(t *testing.T) {
	tempDir := t.TempDir()
	chdirForTest(t, tempDir)
	unsetEnvForTest(t, "LISTEN_ADDR")

	writeDotEnvFile(t, tempDir, "LISTEN_ADDR=:9090\n")

	if err := loadDefaultDotEnv(); err != nil {
		t.Fatalf("loadDefaultDotEnv returned error: %v", err)
	}

	cfg, err := web.LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv returned error: %v", err)
	}

	if cfg.ListenAddr != ":9090" {
		t.Fatalf("expected ListenAddr %q, got %q", ":9090", cfg.ListenAddr)
	}
}

func TestLoadDefaultDotEnvPreservesOSEnvironment(t *testing.T) {
	tempDir := t.TempDir()
	chdirForTest(t, tempDir)
	t.Setenv("LISTEN_ADDR", ":7070")

	writeDotEnvFile(t, tempDir, "LISTEN_ADDR=:9090\n")

	if err := loadDefaultDotEnv(); err != nil {
		t.Fatalf("loadDefaultDotEnv returned error: %v", err)
	}

	cfg, err := web.LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv returned error: %v", err)
	}

	if cfg.ListenAddr != ":7070" {
		t.Fatalf("expected ListenAddr %q, got %q", ":7070", cfg.ListenAddr)
	}
}

func TestLoadDefaultDotEnvInvalidFileFails(t *testing.T) {
	tempDir := t.TempDir()
	chdirForTest(t, tempDir)

	writeDotEnvFile(t, tempDir, "INVALID LINE\n")

	err := loadDefaultDotEnv()
	if err == nil {
		t.Fatal("expected loadDefaultDotEnv to fail for invalid .env")
	}
	if !strings.Contains(err.Error(), "load .env") {
		t.Fatalf("expected wrapped load error, got %v", err)
	}
}

func chdirForTest(t *testing.T, dir string) {
	t.Helper()

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd returned error: %v", err)
	}

	if err := os.Chdir(dir); err != nil {
		t.Fatalf("Chdir returned error: %v", err)
	}

	t.Cleanup(func() {
		if err := os.Chdir(wd); err != nil {
			t.Fatalf("restoring working directory failed: %v", err)
		}
	})
}

func writeDotEnvFile(t *testing.T, dir, contents string) {
	t.Helper()

	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("WriteFile returned error: %v", err)
	}
}

func unsetEnvForTest(t *testing.T, key string) {
	t.Helper()

	value, ok := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("Unsetenv returned error: %v", err)
	}

	t.Cleanup(func() {
		var err error
		if ok {
			err = os.Setenv(key, value)
		} else {
			err = os.Unsetenv(key)
		}
		if err != nil {
			t.Fatalf("restoring %s failed: %v", key, err)
		}
	})
}

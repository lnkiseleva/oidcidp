package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"oidcidp/internal/store"
)

func TestRunRequiresBootstrapSettingsOnCleanInstallation(t *testing.T) {
	const secret = "bootstrap-secret-for-logging-test"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, test := range []struct{ name, cfg, field string }{
		{"missing username", "startAdminPassword: " + secret, "startAdminUsername"},
		{"empty username", "startAdminUsername: ''\nstartAdminPassword: " + secret, "startAdminUsername"},
		{"missing password", "startAdminUsername: operator", "startAdminPassword"},
		{"empty password", "startAdminUsername: operator\nstartAdminPassword: ''", "startAdminPassword"},
		{"null password", "startAdminUsername: operator\nstartAdminPassword:", "startAdminPassword"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "oidcidp.yaml")
			cfg := "dataDir: ./state\nlistenAddress: '127.0.0.1:0'\n" + test.cfg + "\n"
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := run(ctx, []string{"-config", path}, logger)
			if err == nil || !strings.Contains(err.Error(), test.field) || strings.Contains(err.Error(), secret) {
				t.Fatal("expected a sanitized diagnostic for the invalid bootstrap field")
			}
			db, err := store.Open(t.Context(), filepath.Join(dir, "state"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			complete, err := db.SetupComplete(t.Context())
			if err != nil || complete {
				t.Errorf("invalid startup completed setup: %t, %v", complete, err)
			}
		})
	}
}

func TestRunDefaultMemoryRequiresBootstrapWithoutCreatingDatabase(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, test := range []struct{ name, cfg, field string }{
		{"empty file", "", "startAdminUsername"},
		{"whitespace only", "  \n\n", "startAdminUsername"},
		{"comments only", "# Configure the first administrator\n", "startAdminUsername"},
		{"missing password", "startAdminUsername: operator\n", "startAdminPassword"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "oidcidp.yaml")
			if err := os.WriteFile(path, []byte(test.cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := run(ctx, []string{"-config", path}, logger)
			if err == nil || !strings.Contains(err.Error(), test.field) {
				t.Fatalf("expected the bootstrap diagnostic for %s, got %v", test.field, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
				t.Fatal("memory startup created files next to the configuration")
			}
		})
	}
}

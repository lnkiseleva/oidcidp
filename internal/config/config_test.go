package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadProtectedConfiguration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oidcidp.yaml")
	data := "dataDir: ./state\nsecureCookies: true\nstartAdminUsername: operator\nstartAdminPassword: '  a: b # exact  '\n"
	if err := os.WriteFile(path, []byte(data), 0o400); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Storage: StorageSQLite, DataDir: filepath.Join(dir, "state"), ListenAddress: "127.0.0.1:8080",
		SecureCookies: true, StartAdminUsername: "operator", StartAdminPassword: "  a: b # exact  ",
	}
	if cfg != want || cfg.ValidateBootstrap() != nil {
		t.Error("failed to preserve explicit values, resolve dataDir, or apply defaults")
	}
}

func TestStorageSelection(t *testing.T) {
	for _, test := range []struct {
		name, data, storage, dataDir string
	}{
		{"default", "{}", StorageMemory, ""},
		{"explicit memory", "storage: memory", StorageMemory, ""},
		{"explicit SQLite", "storage: sqlite\ndataDir: ./state", StorageSQLite, "state"},
		{"legacy SQLite", "dataDir: ./state", StorageSQLite, "state"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "oidcidp.yaml")
			if err := os.WriteFile(path, []byte(test.data), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			wantDir := test.dataDir
			if wantDir != "" {
				wantDir = filepath.Join(dir, wantDir)
			}
			if cfg.Storage != test.storage || cfg.DataDir != wantDir {
				t.Errorf("storage = %q and dataDir = %q, want %q and %q", cfg.Storage, cfg.DataDir, test.storage, wantDir)
			}
		})
	}
}

func TestLoadRejectsInvalidConfigurationWithoutRevealingValues(t *testing.T) {
	const secret = "YAML-secret-for-logging-test"
	for _, test := range []struct {
		name, data, diagnostic string
		mode                   os.FileMode
	}{
		{"group-readable", "dataDir: ./state", "only to its owner", 0o640},
		{"syntax", "startAdminPassword: [" + secret, "YAML mapping", 0o600},
		{"unknown", "dataDir: ./state\n" + secret + ": unknown", "unknown configuration parameter", 0o600},
		{"duplicate", "dataDir: ./state\nstartAdminPassword: old\nstartAdminPassword: " + secret, "startAdminPassword", 0o600},
		{"multiple documents", "dataDir: ./state\n---\nsecret: " + secret, "exactly one", 0o600},
		{"wrong password type", "dataDir: ./state\nstartAdminPassword: [" + secret + "]", "startAdminPassword", 0o600},
		{"alias", "dataDir: &secret " + secret + "\nstartAdminPassword: *secret", "startAdminPassword", 0o600},
		{"wrong cookie type", "dataDir: ./state\nsecureCookies: '" + secret + "'", "secureCookies", 0o600},
		{"missing SQLite dataDir", "storage: sqlite\nstartAdminPassword: " + secret, "dataDir", 0o600},
		{"empty legacy dataDir", "dataDir: ''", "dataDir", 0o600},
		{"memory dataDir", "storage: memory\ndataDir: " + secret, "dataDir", 0o600},
		{"unknown storage", "storage: " + secret, "storage must be memory or sqlite", 0o600},
		{"empty storage", "storage: ''", "storage must be memory or sqlite", 0o600},
		{"null storage", "storage:", "storage", 0o600},
		{"wrong storage type", "storage: [" + secret + "]", "storage", 0o600},
		{"oversized", "# " + strings.Repeat(secret, maxConfigBytes), "too large", 0o600},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "oidcidp.yaml")
			if err := os.WriteFile(path, []byte(test.data), test.mode); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), test.diagnostic) || strings.Contains(err.Error(), secret) {
				t.Error("expected a sanitized diagnostic for the invalid configuration")
			}
		})
	}
	if _, err := Load(t.TempDir()); err == nil {
		t.Error("accepted a configuration directory")
	}
}

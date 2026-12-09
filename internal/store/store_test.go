package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenChecksWriteAccessOnExistingDataDirectory(t *testing.T) {
	for _, test := range []struct {
		name    string
		mode    os.FileMode
		allowed bool
	}{
		{"owner only", 0o700, true},
		{"owner writable", 0o755, true},
		{"group writable", 0o770, false},
		{"world writable", 0o777, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, test.mode); err != nil {
				t.Fatal(err)
			}
			s, err := Open(t.Context(), dir)
			if s != nil {
				defer s.Close()
			}
			if test.allowed {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "writable by group or others") {
				t.Fatal("expected a diagnostic about unsafe data directory permissions")
			}
			if _, err := os.Stat(filepath.Join(dir, dbFilename)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("application attempted to create a database in an unsafe directory")
			}
		})
	}
}

func TestMigrationRollbackAndRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "persistent state#?")
	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for name, mode := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, dbFilename): 0o600} {
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("unexpected mode for %s: %v", filepath.Base(name), err)
		}
	}
	version := len(migrations)
	assertQueryInt(t, s.db, "PRAGMA user_version", version)
	assertQueryInt(t, s.db, "PRAGMA foreign_keys", 1)
	broken := "CREATE TABLE later (id INTEGER); INSERT INTO missing VALUES (1);"
	if err := applyMigration(t.Context(), s.db, version+1, broken); err == nil {
		t.Fatal("invalid migration succeeded")
	}
	assertQueryInt(t, s.db, "PRAGMA user_version", version)
	assertQueryInt(t, s.db, "SELECT count(*) FROM sqlite_schema WHERE name = 'later'", 0)
	if err := applyMigration(t.Context(), s.db, version+1, "CREATE TABLE later (id INTEGER);"); err != nil {
		t.Fatal(err)
	}
	assertQueryInt(t, s.db, "PRAGMA user_version", version+1)
	assertQueryInt(t, s.db, "SELECT count(*) FROM sqlite_schema WHERE name = 'later'", 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if newer, err := Open(t.Context(), dir); err == nil {
		newer.Close()
		t.Error("started against an unsupported newer schema")
	}
}

func TestUpgradePreservesInitialAdministrator(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, dbFilename)
	if err := prepareDatabaseFile(path); err != nil {
		t.Fatal(err)
	}
	oldDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer oldDB.Close()
	if err := migrate(t.Context(), oldDB, migrations[:1]); err != nil {
		t.Fatal(err)
	}
	if err := (&Store{db: oldDB}).CreateInitialAdmin(t.Context(), "operator", "old-admin-hash"); err != nil {
		t.Fatal(err)
	}
	if err := oldDB.Close(); err != nil {
		t.Fatal(err)
	}

	upgraded, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	admin, err := upgraded.AccountByUsername(t.Context(), "operator")
	if err != nil || admin.ID == "" || admin.Role != RoleAdmin || admin.PasswordHash != "old-admin-hash" || admin.MustChangePassword {
		t.Fatalf("unexpected migrated administrator: %+v, %v", admin, err)
	}
	if complete, err := upgraded.SetupComplete(t.Context()); !complete || err != nil {
		t.Fatalf("setup state changed on upgrade: %t, %v", complete, err)
	}
}

func TestCreateInitialAdminRollsBackOnWriteError(t *testing.T) {
	s, err := Open(t.Context(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	exec(t, s.db, "CREATE TRIGGER reject_account BEFORE INSERT ON accounts BEGIN SELECT RAISE(ABORT, 'test error'); END")
	if err := s.CreateInitialAdmin(t.Context(), "operator", "salted-password-hash"); err == nil {
		t.Fatal("injected write error was ignored")
	}
	complete, err := s.SetupComplete(t.Context())
	if err != nil || complete {
		t.Fatalf("unexpected setup state after write error: %t, %v", complete, err)
	}
	assertQueryInt(t, s.db, "SELECT count(*) FROM accounts", 0)
	exec(t, s.db, "DROP TRIGGER reject_account")
	if err := s.CreateInitialAdmin(t.Context(), "operator", "salted-password-hash"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateInitialAdmin(t.Context(), "other", "salted-password-hash"); !errors.Is(err, ErrSetupClosed) {
		t.Fatalf("second write returned %v", err)
	}
	assertQueryInt(t, s.db, "SELECT count(*) FROM accounts", 1)
	account, err := s.AccountByUsername(t.Context(), "operator")
	if err != nil || account.ID == "" || account.Role != RoleAdmin || account.PasswordHash != "salted-password-hash" {
		t.Fatalf("unexpected administrator record: %+v, %v", account, err)
	}
}

func assertQueryInt(t *testing.T, db *sql.DB, query string, want int) {
	t.Helper()
	var value int
	if err := db.QueryRowContext(t.Context(), query).Scan(&value); err != nil || value != want {
		t.Errorf("%s got %d, want %d: %v", query, value, want, err)
	}
}

func exec(t *testing.T, db *sql.DB, query string) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), query); err != nil {
		t.Fatal(err)
	}
}

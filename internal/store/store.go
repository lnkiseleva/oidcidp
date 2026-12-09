package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"syscall"

	_ "modernc.org/sqlite"
)

const (
	dbFilename = "oidcidp.db"
	RoleAdmin  = "admin"
	RoleUser   = "user"
)

var (
	ErrSetupClosed     = errors.New("initial setup is already complete")
	ErrAccountNotFound = errors.New("account not found")
	ErrUsernameTaken   = errors.New("username already in use")
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

var migrations = []string{"migrations/001_initial.sql", "migrations/002_user_password_state.sql"}

type Store struct {
	db *sql.DB
}

type Account struct {
	ID                 string `json:"id" yaml:"id"`
	Username           string `json:"username" yaml:"username"`
	Role               string `json:"role" yaml:"role"`
	PasswordHash       string `json:"-" yaml:"-"`
	MustChangePassword bool   `json:"mustChangePassword" yaml:"mustChangePassword"`
}

func Open(ctx context.Context, dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, errors.New("create SQLite data directory")
	}
	info, err := os.Stat(dataDir)
	if err != nil || !info.IsDir() {
		return nil, errors.New("inspect SQLite data directory")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("SQLite data directory must not be writable by group or others")
	}
	path, err := filepath.Abs(filepath.Join(dataDir, dbFilename))
	if err != nil {
		return nil, errors.New("resolve SQLite database path")
	}
	if err := prepareDatabaseFile(path); err != nil {
		return nil, err
	}
	uri := url.URL{Scheme: "file", Path: path}
	query := uri.Query()
	query.Add("_pragma", "busy_timeout(2000)")
	query.Add("_pragma", "foreign_keys(1)")
	uri.RawQuery = query.Encode()
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, errors.New("open SQLite database")
	}
	db.SetMaxOpenConns(1)
	if err := migrate(ctx, db, migrations); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func prepareDatabaseFile(path string) error {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return errors.New("open SQLite database file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("SQLite database must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("SQLite database file must be accessible only to its owner")
	}
	return nil
}

func migrate(ctx context.Context, db *sql.DB, files []string) error {
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return errors.New("read SQLite schema version")
	}
	if version < 0 || version > len(files) {
		return fmt.Errorf("unsupported SQLite schema version %d", version)
	}
	for index := version; index < len(files); index++ {
		script, err := migrationFiles.ReadFile(files[index])
		if err != nil {
			return fmt.Errorf("read SQLite migration %d", index+1)
		}
		if err := applyMigration(ctx, db, index+1, string(script)); err != nil {
			return fmt.Errorf("apply SQLite migration %d", index+1)
		}
	}
	return nil
}

func applyMigration(ctx context.Context, db *sql.DB, version int, script string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, script); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", version)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) SetupComplete(ctx context.Context) (bool, error) {
	var completed bool
	err := s.db.QueryRowContext(ctx, "SELECT completed FROM initial_setup WHERE id = 1").Scan(&completed)
	return completed, err
}

func (s *Store) CreateInitialAdmin(ctx context.Context, username, passwordHash string) error {
	id := rand.Text()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, "UPDATE initial_setup SET completed = 1 WHERE id = 1 AND completed = 0")
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrSetupClosed
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO accounts (id, username, role, password_hash) VALUES (?, ?, ?, ?)", id, username, RoleAdmin, passwordHash); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) AccountByUsername(ctx context.Context, username string) (Account, error) {
	var account Account
	err := s.db.QueryRowContext(ctx, "SELECT id, username, role, password_hash, must_change_password FROM accounts WHERE username = ?", username).
		Scan(&account.ID, &account.Username, &account.Role, &account.PasswordHash, &account.MustChangePassword)
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, ErrAccountNotFound
	}
	return account, err
}

func (s *Store) CreateUser(ctx context.Context, username, passwordHash string) error {
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO accounts (id, username, role, password_hash, must_change_password)
		VALUES (?, ?, ?, ?, 1)
		ON CONFLICT (username) DO NOTHING`, rand.Text(), username, RoleUser, passwordHash)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrUsernameTaken
	}
	return nil
}

func (s *Store) ListUsernames(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT username FROM accounts WHERE role = ? ORDER BY username", RoleUser)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var usernames []string
	for rows.Next() {
		var username string
		if err := rows.Scan(&username); err != nil {
			return nil, err
		}
		usernames = append(usernames, username)
	}
	return usernames, rows.Err()
}

func (s *Store) AdminByID(ctx context.Context, id string) (string, error) {
	var username string
	err := s.db.QueryRowContext(ctx, "SELECT username FROM accounts WHERE id = ? AND role = ?", id, RoleAdmin).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrAccountNotFound
	}
	return username, err
}

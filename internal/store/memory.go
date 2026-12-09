package store

import (
	"context"
	"crypto/rand"
	"slices"
	"sync"
)

// Memory holds accounts in memory for the lifetime of the store.
// Its zero value is ready for use.
type Memory struct {
	mu      sync.RWMutex
	account Account
	users   map[string]Account
}

func (m *Memory) SetupComplete(ctx context.Context) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return m.account.ID != "", nil
}

func (m *Memory) CreateInitialAdmin(ctx context.Context, username, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.account.ID != "" {
		return ErrSetupClosed
	}
	if _, exists := m.users[username]; exists {
		return ErrUsernameTaken
	}
	m.account = Account{ID: rand.Text(), Username: username, Role: RoleAdmin, PasswordHash: passwordHash}
	return nil
}

func (m *Memory) AccountByUsername(ctx context.Context, username string) (Account, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return Account{}, err
	}
	if m.account.ID != "" && m.account.Username == username {
		return m.account, nil
	}
	if user, exists := m.users[username]; exists {
		return user, nil
	}
	return Account{}, ErrAccountNotFound
}

func (m *Memory) CreateUser(ctx context.Context, username, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.account.ID != "" && m.account.Username == username {
		return ErrUsernameTaken
	}
	if _, exists := m.users[username]; exists {
		return ErrUsernameTaken
	}
	if m.users == nil {
		m.users = make(map[string]Account)
	}
	m.users[username] = Account{
		ID:                 rand.Text(),
		Username:           username,
		Role:               RoleUser,
		PasswordHash:       passwordHash,
		MustChangePassword: true,
	}
	return nil
}

func (m *Memory) ListUsernames(ctx context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	usernames := make([]string, 0, len(m.users))
	for username := range m.users {
		usernames = append(usernames, username)
	}
	slices.Sort(usernames)
	return usernames, nil
}

func (m *Memory) AdminByID(ctx context.Context, id string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if m.account.ID != id || m.account.Role != RoleAdmin {
		return "", ErrAccountNotFound
	}
	return m.account.Username, nil
}

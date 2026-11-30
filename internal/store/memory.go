package store

import (
	"context"
	"crypto/rand"
	"sync"
)

// Memory holds the initial administrator in memory for the lifetime of the store.
// Its zero value is ready for use.
type Memory struct {
	mu      sync.RWMutex
	account Account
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
	m.account = Account{ID: rand.Text(), Username: username, Role: RoleAdmin, PasswordHash: passwordHash}
	return nil
}

func (m *Memory) AccountByUsername(ctx context.Context, username string) (Account, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return Account{}, err
	}
	if m.account.ID == "" || m.account.Username != username {
		return Account{}, ErrAccountNotFound
	}
	return m.account, nil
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

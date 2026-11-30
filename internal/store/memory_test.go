package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestMemoryInitialSetup(t *testing.T) {
	ctx := t.Context()
	var memory Memory
	if complete, err := memory.SetupComplete(ctx); err != nil || complete {
		t.Fatalf("new memory store setup complete = %t, error = %v", complete, err)
	}
	if _, err := memory.AccountByUsername(ctx, ""); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("lookup before setup = %v", err)
	}
	if _, err := memory.AdminByID(ctx, ""); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("admin lookup before setup = %v", err)
	}

	const contenders = 16
	type result struct {
		username string
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, contenders)
	for i := range contenders {
		go func() {
			username := fmt.Sprintf("operator-%d", i)
			<-start
			results <- result{username, memory.CreateInitialAdmin(ctx, username, "password-hash")}
		}()
	}
	close(start)
	var winner string
	for range contenders {
		result := <-results
		switch {
		case result.err == nil:
			if winner != "" {
				t.Errorf("multiple successful initial setups: %s and %s", winner, result.username)
			}
			winner = result.username
		case errors.Is(result.err, ErrSetupClosed):
			if _, err := memory.AccountByUsername(ctx, result.username); !errors.Is(err, ErrAccountNotFound) {
				t.Errorf("lookup for rejected username %s = %v", result.username, err)
			}
		default:
			t.Errorf("unexpected setup error: %v", result.err)
		}
	}
	if winner == "" {
		t.Fatal("no initial setup succeeded")
	}
	if complete, err := memory.SetupComplete(ctx); err != nil || !complete {
		t.Fatalf("setup complete = %t, error = %v", complete, err)
	}
	account, err := memory.AccountByUsername(ctx, winner)
	if err != nil || account.ID == "" || account.Username != winner || account.Role != RoleAdmin || account.PasswordHash != "password-hash" {
		t.Fatalf("expected the winning administrator with a stable ID and password hash, lookup error = %v", err)
	}
	if name, err := memory.AdminByID(ctx, account.ID); err != nil || name != winner {
		t.Fatalf("admin lookup by ID = %q, %v", name, err)
	}
	var fresh Memory
	if complete, err := fresh.SetupComplete(ctx); err != nil || complete {
		t.Fatalf("independent store setup complete = %t, error = %v", complete, err)
	}
	if _, err := fresh.AdminByID(ctx, account.ID); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("independent store admin lookup = %v", err)
	}
}

func TestMemoryCanceledSetup(t *testing.T) {
	var memory Memory
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := memory.CreateInitialAdmin(ctx, "operator", "password-hash"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled setup error = %v", err)
	}
	if complete, err := memory.SetupComplete(t.Context()); err != nil || complete {
		t.Fatalf("canceled setup changed state: complete = %t, error = %v", complete, err)
	}
}

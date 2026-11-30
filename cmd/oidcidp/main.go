package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"oidcidp/internal/config"
	"oidcidp/internal/password"
	"oidcidp/internal/store"
	"oidcidp/internal/web"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], logger); err != nil {
		logger.Error("OIDC IdP failed", "reason", err.Error())
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, logger *slog.Logger) error {
	flags := flag.NewFlagSet("oidcidp", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to protected YAML configuration")
	if err := flags.Parse(args); err != nil || *path == "" || flags.NArg() != 0 {
		return errors.New("usage: oidcidp -config PATH")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	startupCtx, stopStartup := context.WithTimeout(ctx, 10*time.Second)
	defer stopStartup()
	var storage web.Storage
	if cfg.Storage == config.StorageSQLite {
		db, err := store.Open(startupCtx, cfg.DataDir)
		if err != nil {
			return err
		}
		defer db.Close()
		storage = db
	} else {
		storage = &store.Memory{}
	}
	complete, err := storage.SetupComplete(startupCtx)
	if err != nil {
		return errors.New("read initial setup state")
	}
	var bootstrap web.Bootstrap
	if !complete {
		if err := cfg.ValidateBootstrap(); err != nil {
			return err
		}
		bootstrap = web.Bootstrap{
			Username:     cfg.StartAdminUsername,
			PasswordHash: password.Hash(cfg.StartAdminPassword),
		}
	}
	cfg.StartAdminPassword = ""

	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(startupCtx, "tcp", cfg.ListenAddress)
	if err != nil {
		return errors.New("listen on the configured address")
	}
	stopStartup()
	server := &http.Server{
		Handler:           web.New(storage, bootstrap, cfg.SecureCookies, logger),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 * 1024,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	logger.Info("OIDC IdP listening", "address", listener.Addr().String(), "setup_required", !complete)
	return serve(ctx, server, listener)
}

func serve(ctx context.Context, server *http.Server, listener net.Listener) error {
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Serve(listener) }()
	select {
	case err := <-serverDone:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("serve HTTP")
		}
		return nil
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return errors.New("shut down HTTP server")
		}
		<-serverDone
		return nil
	}
}

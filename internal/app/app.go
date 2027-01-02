// Package app wires configuration, logging, and HTTP server lifecycle for
// idrac-proxy.
package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/agoodkind/idrac-proxy/internal/adapters/cloudflare"
	"github.com/agoodkind/idrac-proxy/internal/adapters/config"
	"github.com/agoodkind/idrac-proxy/internal/adapters/idrac"
	"github.com/agoodkind/idrac-proxy/internal/core"
)

const (
	defaultConfigPath        = "/etc/idrac-proxy/config.json"
	defaultReadHeaderTimeout = 10 * time.Second
	defaultShutdownTimeout   = 10 * time.Second
)

var errServerPanic = errors.New("http server panic")

// Main parses command-line flags, starts the proxy server, and returns the
// process exit code.
//
// It reads the JSON configuration path from the -config flag, initializes a
// structured JSON logger on stdout, and delegates execution to Run.
//
// Example exit code on clean shutdown:
//
//	0
func Main() int {
	configPath := flag.String("config", defaultConfigPath, "Path to JSON configuration file")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := Run(*configPath, logger); err != nil {
		logger.Error("idrac-proxy exited with error", "error", err)

		return 1
	}

	return 0
}

// Run loads configuration from configPath, verifies Cloudflare Access tokens,
// and serves proxied iDRAC requests until a termination signal arrives.
//
// Example configuration file:
//
//	{
//	  "team_domain": "example.cloudflareaccess.com",
//	  "listen_addr": ":8080",
//	  "targets": [
//	    {
//	      "public_host": "r640-idrac.infra.example.com",
//	      "upstream_url": "https://10.0.0.10",
//	      "audience": "aud-tag",
//	      "username": "root",
//	      "password_env": "R640_IDRAC_PASSWORD",
//	      "insecure_skip_verify": true
//	    }
//	  ]
//	}
func Run(configPath string, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}

	cfg, err := config.LoadFile(configPath)
	if err != nil {
		logger.Error("load config failed", "path", configPath, "error", err)

		return fmt.Errorf("load config %q: %w", configPath, err)
	}

	listenAddr, targets, err := core.ValidateConfig(cfg, config.EnvSecretReader{})
	if err != nil {
		logger.Error("validate config failed", "path", configPath, "error", err)

		return fmt.Errorf("validate config %q: %w", configPath, err)
	}

	verifier := cloudflare.NewVerifier(cfg.TeamDomain, nil, nil)
	handler, err := idrac.NewServer(targets, verifier, nil, nil, logger)
	if err != nil {
		logger.Error("initialize proxy server failed", "error", err)

		return fmt.Errorf("initialize proxy server: %w", err)
	}

	httpServer := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				logger.Error(
					"http server panicked",
					"err",
					fmt.Errorf("%w: %v", errServerPanic, recovered),
				)
			}

			close(errCh)
		}()

		logger.Info("idrac-proxy listening", "addr", listenAddr, "targets", len(targets))
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("http server failed", "error", err)

			return fmt.Errorf("serve http: %w", err)
		}

		return nil
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
		defer cancel()

		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("http server shutdown failed", "error", err)

			return fmt.Errorf("shutdown http server: %w", err)
		}

		return nil
	}
}

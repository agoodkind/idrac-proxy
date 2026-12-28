// Command idrac-proxy verifies Cloudflare Access JWTs and reverse-proxies authenticated requests to Dell iDRAC consoles.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/agoodkind/idrac-proxy/internal/access"
	"github.com/agoodkind/idrac-proxy/internal/proxy"
)

func main() {
	configPath := flag.String("config", "/etc/idrac-proxy/config.json", "Path to JSON configuration file")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(*configPath, logger); err != nil {
		logger.Error("idrac-proxy exited with error", "error", err)
		os.Exit(1)
	}
}

func run(configPath string, logger *slog.Logger) error {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read config %q: %w", configPath, err)
	}
	var cfg proxy.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse config %q: %w", configPath, err)
	}
	if cfg.TeamDomain == "" {
		return fmt.Errorf("config %q missing team_domain", configPath)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8080"
	}

	verifier := access.NewVerifier(cfg.TeamDomain, nil)
	handler, err := proxy.NewServer(cfg, verifier, logger)
	if err != nil {
		return err
	}

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("idrac-proxy listening", "addr", cfg.ListenAddr, "targets", len(cfg.Targets))
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}
}

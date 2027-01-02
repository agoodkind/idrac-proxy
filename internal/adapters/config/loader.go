// Package config loads declarative JSON configuration files and resolves
// runtime secrets from process environment variables.
package config

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"

	"github.com/agoodkind/idrac-proxy/internal/core"
)

// EnvSecretReader implements core.SecretReader using process environment
// variables.
type EnvSecretReader struct{}

// ReadSecret returns the environment variable value for name.
//
// It delegates directly to [os.Getenv] so callers receive an empty string when
// the variable is unset.
//
// Example return value when R640_IDRAC_PASSWORD is set:
//
//	"example-password"
func (EnvSecretReader) ReadSecret(name string) string {
	return os.Getenv(name)
}

// LoadFile reads and parses a JSON idrac-proxy configuration file from path.
//
// It fails when the file cannot be read or contains invalid JSON.
//
// Example configuration file:
//
//	{
//	  "team_domain": "example.cloudflareaccess.com",
//	  "listen_addr": ":8080",
//	  "targets": []
//	}
func LoadFile(path string) (core.Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		slog.Error("read config file failed", "path", path, "error", err)

		return core.Config{}, fmt.Errorf("read config %q: %w", path, err)
	}

	var cfg core.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		slog.Error("parse config file failed", "path", path, "error", err)

		return core.Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}

	return cfg, nil
}

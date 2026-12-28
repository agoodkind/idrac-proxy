// Package proxy authenticates incoming requests with Cloudflare Access and forwards them to configured Dell iDRAC origins.
package proxy

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/agoodkind/idrac-proxy/internal/access"
)

// TargetConfig describes one iDRAC backend routed by public hostname.
type TargetConfig struct {
	PublicHost         string `json:"public_host"`
	UpstreamURL        string `json:"upstream_url"`
	Audience           string `json:"audience"`
	Username           string `json:"username"`
	PasswordEnv        string `json:"password_env"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
}

// Config is the top-level JSON configuration file for idrac-proxy.
type Config struct {
	TeamDomain string         `json:"team_domain"`
	ListenAddr string         `json:"listen_addr"`
	Targets    []TargetConfig `json:"targets"`
}

// TokenVerifier abstracts Cloudflare Access JWT verification.
type TokenVerifier interface {
	Verify(ctx context.Context, rawToken string, expectedAudience string) (*access.Claims, error)
}

type routedTarget struct {
	audience    string
	basicHeader string
	proxy       *httputil.ReverseProxy
}

// Server serves authenticated reverse-proxy traffic for configured iDRAC hosts.
type Server struct {
	verifier TokenVerifier
	targets  map[string]*routedTarget
	logger   *slog.Logger
}

// NewServer constructs a Server from Config, failing immediately if any required password environment variable is missing.
func NewServer(cfg Config, verifier TokenVerifier, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if len(cfg.Targets) == 0 {
		return nil, errors.New("config must declare at least one iDRAC target")
	}

	targets := make(map[string]*routedTarget, len(cfg.Targets))
	for _, targetCfg := range cfg.Targets {
		host := strings.ToLower(strings.TrimSpace(targetCfg.PublicHost))
		if host == "" {
			return nil, errors.New("target public_host cannot be empty")
		}
		if targetCfg.Audience == "" {
			return nil, fmt.Errorf("target %q missing audience", host)
		}
		if targetCfg.Username == "" {
			return nil, fmt.Errorf("target %q missing username", host)
		}
		if targetCfg.PasswordEnv == "" {
			return nil, fmt.Errorf("target %q missing password_env", host)
		}
		password := os.Getenv(targetCfg.PasswordEnv)
		if password == "" {
			return nil, fmt.Errorf("target %q required environment variable %s is unset or empty", host, targetCfg.PasswordEnv)
		}

		upstream, err := url.Parse(targetCfg.UpstreamURL)
		if err != nil || upstream.Scheme == "" || upstream.Host == "" {
			return nil, fmt.Errorf("target %q invalid upstream_url %q", host, targetCfg.UpstreamURL)
		}

		basicAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(targetCfg.Username+":"+password))
		transport := &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: targetCfg.InsecureSkipVerify,
			},
		}

		rp := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(upstream)
				pr.Out.Host = upstream.Host
				pr.Out.Header.Del("Cf-Access-Jwt-Assertion")
				pr.Out.Header.Set("Authorization", basicAuth)
			},
			Transport: transport,
		}

		targets[host] = &routedTarget{
			audience:    targetCfg.Audience,
			basicHeader: basicAuth,
			proxy:       rp,
		}
	}

	return &Server{
		verifier: verifier,
		targets:  targets,
		logger:   logger,
	}, nil
}

// ServeHTTP handles /healthz and authenticates all other requests before proxying to the matching iDRAC origin.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	}

	host := stripPort(strings.ToLower(strings.TrimSpace(r.Host)))
	target, ok := s.targets[host]
	if !ok {
		http.Error(w, "unknown iDRAC host", http.StatusNotFound)
		return
	}

	rawToken := access.ExtractToken(r)
	claims, err := s.verifier.Verify(r.Context(), rawToken, target.audience)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, access.ErrAudienceMismatch) {
			status = http.StatusForbidden
		}
		s.logger.Warn("rejected request", "host", host, "status", status, "error", err)
		http.Error(w, http.StatusText(status), status)
		return
	}

	s.logger.Info("proxying authenticated iDRAC request", "host", host, "user", claims.Email, "method", r.Method, "path", r.URL.Path)
	target.proxy.ServeHTTP(w, r)
}

func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// Package proxy authenticates requests with Cloudflare Access and forwards
// them to configured Dell iDRAC origins.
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

const (
	dialTimeout         = 15 * time.Second
	dialKeepAlive       = 30 * time.Second
	tlsHandshakeTimeout = 10 * time.Second
)

var (
	// ErrNoTargets reports a Config containing zero iDRAC target entries.
	ErrNoTargets = errors.New("config must declare at least one idrac target")
	// ErrEmptyPublicHost reports a TargetConfig with an empty public_host.
	ErrEmptyPublicHost = errors.New("target public_host cannot be empty")
	// ErrMissingAudience reports a TargetConfig without an audience tag.
	ErrMissingAudience = errors.New("target missing audience")
	// ErrMissingUsername reports a TargetConfig without an iDRAC username.
	ErrMissingUsername = errors.New("target missing username")
	// ErrMissingPasswordEnv reports a TargetConfig without password_env.
	ErrMissingPasswordEnv = errors.New("target missing password_env")
	// ErrUnsetPasswordEnv reports a missing or empty password env variable.
	ErrUnsetPasswordEnv = errors.New("target required environment variable is unset or empty")
	// ErrInvalidUpstreamURL reports a malformed or schemeless upstream_url.
	ErrInvalidUpstreamURL = errors.New("target invalid upstream_url")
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

// NewServer constructs a Server from Config, failing if any target setting or
// required password environment variable is missing.
//
// Each TargetConfig entry is validated at startup and bound to its lowercase
// public_host with a dedicated reverse proxy and Basic auth header.
//
// Example Config:
//
//	Config{
//	  TeamDomain: "example.cloudflareaccess.com",
//	  Targets: []TargetConfig{
//	    {
//	      PublicHost:  "r640-idrac.infra.example.com",
//	      UpstreamURL: "https://10.0.0.10",
//	      Audience:    "aud-tag",
//	      Username:    "root",
//	      PasswordEnv: "R640_IDRAC_PASSWORD",
//	    },
//	  },
//	}
func NewServer(cfg Config, verifier TokenVerifier, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}

	if len(cfg.Targets) == 0 {
		return nil, ErrNoTargets
	}

	targets := make(map[string]*routedTarget, len(cfg.Targets))
	for _, targetCfg := range cfg.Targets {
		host, routed, err := buildTarget(targetCfg)
		if err != nil {
			logger.Error("invalid target config", "host", targetCfg.PublicHost, "error", err)

			return nil, err
		}

		targets[host] = routed
	}

	return &Server{
		verifier: verifier,
		targets:  targets,
		logger:   logger,
	}, nil
}

func buildTarget(targetCfg TargetConfig) (string, *routedTarget, error) {
	host := strings.ToLower(strings.TrimSpace(targetCfg.PublicHost))
	if host == "" {
		slog.Error("target config missing public_host", "err", ErrEmptyPublicHost)

		return "", nil, ErrEmptyPublicHost
	}

	if targetCfg.Audience == "" {
		slog.Error("target config missing audience", "host", host, "err", ErrMissingAudience)

		return "", nil, fmt.Errorf("%w: %s", ErrMissingAudience, host)
	}

	if targetCfg.Username == "" {
		slog.Error("target config missing username", "host", host, "err", ErrMissingUsername)

		return "", nil, fmt.Errorf("%w: %s", ErrMissingUsername, host)
	}

	if targetCfg.PasswordEnv == "" {
		slog.Error("target config missing password_env", "host", host, "err", ErrMissingPasswordEnv)

		return "", nil, fmt.Errorf("%w: %s", ErrMissingPasswordEnv, host)
	}

	password := os.Getenv(targetCfg.PasswordEnv)
	if password == "" {
		slog.Error(
			"target password env var unset",
			"host",
			host,
			"env",
			targetCfg.PasswordEnv,
			"err",
			ErrUnsetPasswordEnv,
		)

		return "", nil, fmt.Errorf("%w: %s (%s)", ErrUnsetPasswordEnv, host, targetCfg.PasswordEnv)
	}

	upstream, err := url.Parse(targetCfg.UpstreamURL)
	if err != nil || upstream.Scheme == "" || upstream.Host == "" {
		slog.Error(
			"target config invalid upstream_url",
			"host",
			host,
			"url",
			targetCfg.UpstreamURL,
			"err",
			ErrInvalidUpstreamURL,
		)

		return "", nil, fmt.Errorf(
			"%w: %s (%q)",
			ErrInvalidUpstreamURL,
			host,
			targetCfg.UpstreamURL,
		)
	}

	basicAuth := "Basic " + base64.StdEncoding.EncodeToString(
		[]byte(targetCfg.Username+":"+password),
	)
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if targetCfg.InsecureSkipVerify {
		tlsConfig.InsecureSkipVerify = true // #nosec G402 -- operator-configured iDRAC self-signed TLS option
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: dialKeepAlive,
		}).DialContext,
		TLSHandshakeTimeout: tlsHandshakeTimeout,
		TLSClientConfig:     tlsConfig,
	}

	reverseProxy := &httputil.ReverseProxy{
		Rewrite: func(proxyReq *httputil.ProxyRequest) {
			proxyReq.SetURL(upstream)
			proxyReq.Out.Host = upstream.Host
			proxyReq.Out.Header.Del("Cf-Access-Jwt-Assertion")
			proxyReq.Out.Header.Set("Authorization", basicAuth)
		},
		Transport: transport,
	}

	return host, &routedTarget{
		audience:    targetCfg.Audience,
		basicHeader: basicAuth,
		proxy:       reverseProxy,
	}, nil
}

// ServeHTTP handles /healthz and authenticates all other requests before
// proxying them to the matching iDRAC origin.
//
// Requests matching a configured Host header must carry a valid Cloudflare
// Access JWT for that host audience. Authenticated requests receive upstream
// Basic authorization and have Cf-Access-Jwt-Assertion removed.
//
// Example health check response body:
//
//	ok
func (s *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path == "/healthz" {
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte("ok\n"))

		return
	}

	host := stripPort(strings.ToLower(strings.TrimSpace(request.Host)))
	target, found := s.targets[host]
	if !found {
		http.Error(writer, "unknown iDRAC host", http.StatusNotFound)

		return
	}

	rawToken := access.ExtractToken(request)
	claims, err := s.verifier.Verify(request.Context(), rawToken, target.audience)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, access.ErrAudienceMismatch) {
			status = http.StatusForbidden
		}

		s.logger.Warn("rejected request", "host", host, "status", status, "error", err)
		http.Error(writer, http.StatusText(status), status)

		return
	}

	s.logger.Info(
		"proxying authenticated iDRAC request",
		"host",
		host,
		"user",
		claims.Email,
		"method",
		request.Method,
		"path",
		request.URL.Path,
	)
	target.proxy.ServeHTTP(writer, request)
}

func stripPort(host string) string {
	if stripped, _, err := net.SplitHostPort(host); err == nil {
		return stripped
	}

	return host
}

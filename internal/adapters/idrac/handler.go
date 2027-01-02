package idrac

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"github.com/agoodkind/idrac-proxy/internal/adapters/cloudflare"
	"github.com/agoodkind/idrac-proxy/internal/core"
)

type routedTarget struct {
	target      core.Target
	basicHeader string
	issuer      core.SessionIssuer
	proxy       *httputil.ReverseProxy

	mu     sync.Mutex
	cached *core.Session
}

func (r *routedTarget) getOrIssueSession(
	ctx context.Context,
	now time.Time,
) (*core.Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if core.IsSessionValid(r.cached, now) {
		return r.cached, nil
	}

	issued, err := r.issuer.IssueSession(ctx, r.target)
	if err != nil {
		slog.Error("issue idrac session failed", "host", r.target.PublicHost, "error", err)

		return nil, fmt.Errorf("issue session for %s: %w", r.target.PublicHost, err)
	}

	r.cached = issued

	return issued, nil
}

func (r *routedTarget) invalidateSession() {
	r.mu.Lock()
	r.cached = nil
	r.mu.Unlock()
}

// Server authenticates incoming requests via core.TokenVerifier, bootstraps
// Dell iDRAC9 web sessions, and reverse-proxies HTTP and WebSocket traffic.
type Server struct {
	verifier core.TokenVerifier
	targets  map[string]*routedTarget
	clock    core.Clock
	logger   *slog.Logger
}

// NewServer constructs a Server from validated targets and explicit port
// implementations.
//
// Passing a nil issuer creates a per-target SessionClient with that target
// TLS transport, and nil clock or logger values fall back to defaults.
//
// Example target map key:
//
//	"collingwood-r640-1-idrac.infra.goodkind.io"
func NewServer(
	targets map[string]core.Target,
	verifier core.TokenVerifier,
	issuer core.SessionIssuer,
	clock core.Clock,
	logger *slog.Logger,
) (*Server, error) {
	if len(targets) == 0 {
		return nil, core.ErrNoTargets
	}

	if clock == nil {
		clock = systemClock{}
	}

	if logger == nil {
		logger = slog.Default()
	}

	routed := make(map[string]*routedTarget, len(targets))
	for host, target := range targets {
		transport := newUpstreamTransport(target.InsecureSkipVerify)
		targetIssuer := issuer
		if targetIssuer == nil {
			targetIssuer = NewSessionClient(transport, clock)
		}

		basicAuth := "Basic " + base64.StdEncoding.EncodeToString(
			[]byte(target.Username+":"+target.Credential),
		)

		entry := &routedTarget{
			target:      target,
			basicHeader: basicAuth,
			issuer:      targetIssuer,
		}
		entry.proxy = buildReverseProxy(entry, transport)
		routed[host] = entry
	}

	return &Server{
		verifier: verifier,
		targets:  routed,
		clock:    clock,
		logger:   logger,
	}, nil
}

func buildReverseProxy(entry *routedTarget, transport http.RoundTripper) *httputil.ReverseProxy {
	target := entry.target

	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(proxyReq *httputil.ProxyRequest) {
			proxyReq.SetURL(target.Upstream)
			proxyReq.Out.Host = target.Upstream.Host
			proxyReq.Out.Header.Del("Cf-Access-Jwt-Assertion")

			if origin := proxyReq.In.Header.Get("Origin"); origin != "" {
				proxyReq.Out.Header.Set("Origin", core.RewriteOrigin(origin, target))
			}

			if referer := proxyReq.In.Header.Get("Referer"); referer != "" {
				proxyReq.Out.Header.Set("Referer", core.RewriteReferer(referer, target))
			}

			if core.SelectAuthMode(proxyReq.In.URL.Path) == core.AuthModeBasic {
				proxyReq.Out.Header.Set("Authorization", entry.basicHeader)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if location := resp.Header.Get("Location"); location != "" {
				resp.Header.Set("Location", core.RewriteLocation(location, target))
			}

			rawCookies := resp.Header.Values("Set-Cookie")
			if len(rawCookies) > 0 {
				resp.Header.Del("Set-Cookie")

				for _, rawCookie := range rawCookies {
					resp.Header.Add("Set-Cookie", core.SanitizeSetCookie(rawCookie))
				}
			}

			if resp.StatusCode == http.StatusUnauthorized {
				entry.invalidateSession()
			}

			return nil
		},
	}
}

// ServeHTTP handles /healthz, verifies Cloudflare Access JWTs, bootstraps
// iDRAC9 web sessions on entry pages, and forwards all other requests.
//
// Requests for /healthz return HTTP 200 with body "ok\n" without JWT checks.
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

	host := core.StripPort(strings.ToLower(strings.TrimSpace(request.Host)))
	entry, found := s.targets[host]
	if !found {
		http.Error(writer, "unknown iDRAC host", http.StatusNotFound)

		return
	}

	rawToken := cloudflare.ExtractToken(request)
	claims, err := s.verifier.Verify(request.Context(), rawToken, entry.target.Audience)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, core.ErrAudienceMismatch) {
			status = http.StatusForbidden
		}

		s.logger.Warn("rejected request", "host", host, "status", status, "error", err)
		http.Error(writer, http.StatusText(status), status)

		return
	}

	if core.ShouldBootstrapSession(
		request.Method,
		request.URL.Path,
		request.URL.RawQuery,
		hasSessionCookie(request),
	) {
		s.bootstrapWebSession(writer, request, entry, claims.Email)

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
	entry.proxy.ServeHTTP(writer, request)
}

func (s *Server) bootstrapWebSession(
	writer http.ResponseWriter,
	request *http.Request,
	entry *routedTarget,
	userEmail string,
) {
	session, err := entry.getOrIssueSession(request.Context(), s.clock.Now())
	if err != nil {
		s.logger.Error(
			"issue idrac session failed",
			"host",
			entry.target.PublicHost,
			"user",
			userEmail,
			"error",
			err,
		)
		http.Error(writer, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)

		return
	}

	http.SetCookie(
		writer,
		&http.Cookie{
			Name:     session.CookieName,
			Value:    session.CookieValue,
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		},
	)
	s.logger.Info(
		"bootstrapped authenticated iDRAC web session",
		"host",
		entry.target.PublicHost,
		"user",
		userEmail,
		"ui_flavor",
		entry.target.UIFlavor,
	)
	http.Redirect(writer, request, core.BootstrapRedirectPath(session.XSRFToken), http.StatusFound)
}

func hasSessionCookie(request *http.Request) bool {
	cookie, err := request.Cookie(core.SessionCookieName())

	return err == nil && strings.TrimSpace(cookie.Value) != ""
}

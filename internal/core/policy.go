package core

import (
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	defaultListenAddr      = ":8080"
	idracSessionCookieName = "-http-session-"
	sessionExpiryMargin    = 30 * time.Second
	redfishPathPrefix      = "/redfish/"
	restguiIndexPath       = "/restgui/index.html"
	restguiStartPath       = "/restgui/start.html"
	rootPath               = "/"
	publicScheme           = "https"
)

// ValidateConfig validates cfg, resolves target passwords through secrets,
// and returns normalized targets indexed by lowercase public hostname.
//
// Missing required fields, duplicate public_host entries, malformed upstream
// URLs, or empty secrets return a sentinel error.
//
// Example validated listen address:
//
//	":8080"
func ValidateConfig(cfg Config, secrets SecretReader) (string, map[string]Target, error) {
	if strings.TrimSpace(cfg.TeamDomain) == "" {
		return "", nil, ErrMissingTeamDomain
	}

	if len(cfg.Targets) == 0 {
		return "", nil, ErrNoTargets
	}

	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}

	targets := make(map[string]Target, len(cfg.Targets))
	for _, raw := range cfg.Targets {
		target, err := validateTarget(raw, secrets)
		if err != nil {
			return "", nil, err
		}

		if _, exists := targets[target.PublicHost]; exists {
			slog.Error(
				"duplicate target public_host",
				"host",
				target.PublicHost,
				"err",
				ErrDuplicatePublicHost,
			)

			return "", nil, fmt.Errorf("%w: %s", ErrDuplicatePublicHost, target.PublicHost)
		}

		targets[target.PublicHost] = target
	}

	return listenAddr, targets, nil
}

func validateTarget(raw TargetConfig, secrets SecretReader) (Target, error) {
	host := StripPort(strings.ToLower(strings.TrimSpace(raw.PublicHost)))
	if host == "" {
		return Target{}, ErrEmptyPublicHost
	}

	audience := strings.TrimSpace(raw.Audience)
	if audience == "" {
		slog.Error("target missing audience", "host", host, "err", ErrMissingAudience)

		return Target{}, fmt.Errorf("%w: %s", ErrMissingAudience, host)
	}

	username := strings.TrimSpace(raw.Username)
	if username == "" {
		slog.Error("target missing username", "host", host, "err", ErrMissingUsername)

		return Target{}, fmt.Errorf("%w: %s", ErrMissingUsername, host)
	}

	passwordEnv := strings.TrimSpace(raw.PasswordEnv)
	if passwordEnv == "" {
		slog.Error("target missing password_env", "host", host, "err", ErrMissingPasswordEnv)

		return Target{}, fmt.Errorf("%w: %s", ErrMissingPasswordEnv, host)
	}

	cred := ""
	if secrets != nil {
		cred = strings.TrimSpace(secrets.ReadSecret(passwordEnv))
	}

	if cred == "" {
		slog.Error("target password env var unset", "host", host, "err", ErrUnsetPasswordEnv)

		return Target{}, fmt.Errorf("%w: %s", ErrUnsetPasswordEnv, host)
	}

	upstream, err := url.Parse(strings.TrimSpace(raw.UpstreamURL))
	if err != nil || upstream.Scheme == "" || upstream.Host == "" {
		slog.Error(
			"target invalid upstream_url",
			"host",
			host,
			"url",
			raw.UpstreamURL,
			"err",
			ErrInvalidUpstreamURL,
		)

		return Target{}, fmt.Errorf("%w: %s (%q)", ErrInvalidUpstreamURL, host, raw.UpstreamURL)
	}

	flavor := raw.UIFlavor
	if flavor == "" {
		flavor = UIFlavorLegacy
	}

	if flavor != UIFlavorLegacy && flavor != UIFlavorAngular {
		slog.Error(
			"target unsupported ui_flavor",
			"host",
			host,
			"flavor",
			flavor,
			"err",
			ErrUnsupportedUIFlavor,
		)

		return Target{}, fmt.Errorf("%w: %s (%q)", ErrUnsupportedUIFlavor, host, flavor)
	}

	return Target{
		PublicHost:         host,
		Upstream:           upstream,
		Audience:           audience,
		Username:           username,
		Credential:         cred,
		InsecureSkipVerify: raw.InsecureSkipVerify,
		UIFlavor:           flavor,
	}, nil
}

// StripPort removes an optional TCP port suffix from host.
//
// It returns host unchanged when [net.SplitHostPort] does not find a port.
//
// Example return value for "idrac.example.com:443":
//
//	"idrac.example.com"
func StripPort(host string) string {
	if stripped, _, err := net.SplitHostPort(host); err == nil {
		return stripped
	}

	return host
}

// SelectAuthMode chooses AuthModeBasic for Redfish API paths and
// AuthModeWebSession for web UI and sysmgmt requests.
//
// Browser routes rely on Dell iDRAC9 session cookies while Redfish API clients
// authenticate with HTTP Basic headers.
//
// Example return value for "/redfish/v1/Managers":
//
//	AuthModeBasic
func SelectAuthMode(requestPath string) AuthMode {
	if strings.HasPrefix(requestPath, redfishPathPrefix) || requestPath == "/redfish" {
		return AuthModeBasic
	}

	return AuthModeWebSession
}

// ShouldBootstrapSession reports whether an incoming browser request should
// mint a Dell iDRAC9 web session and redirect to the authenticated dashboard.
//
// GET requests to "/" or "/restgui/start.html" always bootstrap, and
// "/restgui/index.html" bootstraps when the session cookie or query token is
// absent.
//
// Example return value for GET "/" without a session cookie:
//
//	true
func ShouldBootstrapSession(
	method string,
	requestPath string,
	rawQuery string,
	hasSessionCookie bool,
) bool {
	if method != "GET" {
		return false
	}

	switch requestPath {
	case rootPath, restguiStartPath:
		return true
	case restguiIndexPath:
		return !hasSessionCookie || strings.TrimSpace(rawQuery) == ""
	default:
		return false
	}
}

// BootstrapRedirectPath builds the authenticated iDRAC9 dashboard URL with
// the XSRF token query parameter expected by both AngularJS and Angular UIs.
//
// An empty token returns "/restgui/index.html" without a query string.
//
// Example return value for token "xsrf-token":
//
//	"/restgui/index.html?xsrf-token"
func BootstrapRedirectPath(xsrfToken string) string {
	if strings.TrimSpace(xsrfToken) == "" {
		return restguiIndexPath
	}

	return restguiIndexPath + "?" + xsrfToken
}

// IsSessionValid reports whether session contains both a session cookie and an
// XSRF token and remains outside the pre-expiry refresh margin.
//
// Nil sessions, incomplete credentials, or sessions expiring within 30 seconds
// return false.
//
// Example return value for a fresh session:
//
//	true
func IsSessionValid(session *Session, now time.Time) bool {
	if session == nil {
		return false
	}

	if strings.TrimSpace(session.CookieValue) == "" || strings.TrimSpace(session.XSRFToken) == "" {
		return false
	}

	return session.ExpiresAt.After(now.Add(sessionExpiryMargin))
}

// RewriteLocation rewrites an upstream Location header targeting
// target.Upstream back to https://<target.PublicHost> while preserving path,
// query, and fragment.
//
// Locations pointing to other hosts or relative paths return unchanged.
//
// Example rewritten header value:
//
//	"https://collingwood-r640-1-idrac.infra.goodkind.io/restgui/start.html"
func RewriteLocation(location string, target Target) string {
	trimmed := strings.TrimSpace(location)
	if trimmed == "" {
		return location
	}

	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return location
	}

	if !strings.EqualFold(StripPort(parsed.Host), StripPort(target.Upstream.Host)) {
		return location
	}

	parsed.Scheme = publicScheme
	parsed.Host = target.PublicHost

	return parsed.String()
}

// RewriteOrigin replaces a public Origin header matching target.PublicHost
// with target.Upstream scheme and host for iDRAC CSRF and WebSocket checks.
//
// Unmatched or empty origins return unchanged or empty.
//
// Example rewritten header value:
//
//	"https://idrac.r640.management.collingwood.goodkind.io"
func RewriteOrigin(origin string, target Target) string {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" {
		return ""
	}

	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return origin
	}

	if !strings.EqualFold(StripPort(parsed.Host), target.PublicHost) {
		return origin
	}

	return target.Upstream.Scheme + "://" + target.Upstream.Host
}

// RewriteReferer replaces a public Referer header matching target.PublicHost
// with target.Upstream's scheme and host while preserving path and query.
//
// Unmatched or empty referers return unchanged or empty.
//
// Example rewritten header value:
//
//	"https://idrac.r640.management.collingwood.goodkind.io/restgui/index.html"
func RewriteReferer(referer string, target Target) string {
	trimmed := strings.TrimSpace(referer)
	if trimmed == "" {
		return ""
	}

	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return referer
	}

	if !strings.EqualFold(StripPort(parsed.Host), target.PublicHost) {
		return referer
	}

	parsed.Scheme = target.Upstream.Scheme
	parsed.Host = target.Upstream.Host

	return parsed.String()
}

// SanitizeSetCookie removes any Domain attribute from a raw Set-Cookie header
// so browsers scope upstream iDRAC cookies to the public proxy host.
//
// All other cookie attributes remain intact in their original order.
//
// Example sanitized header value:
//
//	"-http-session-=abc123; Path=/; Secure; HttpOnly"
func SanitizeSetCookie(rawCookie string) string {
	parts := strings.Split(rawCookie, ";")
	kept := make([]string, 0, len(parts))

	for idx, part := range parts {
		trimmed := strings.TrimSpace(part)
		if idx > 0 && strings.HasPrefix(strings.ToLower(trimmed), "domain=") {
			continue
		}

		kept = append(kept, trimmed)
	}

	return strings.Join(kept, "; ")
}

// SessionCookieName returns the Dell iDRAC9 HTTP session cookie name.
//
// Both legacy AngularJS and newer Angular iDRAC9 consoles store the session
// identifier under this cookie name.
//
// Example return value:
//
//	"-http-session-"
func SessionCookieName() string {
	return idracSessionCookieName
}

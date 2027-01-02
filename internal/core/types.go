// Package core defines domain models, port interfaces, and pure routing and
// header-rewrite rules for idrac-proxy without external transport dependencies.
package core

import (
	"context"
	"errors"
	"net/url"
	"time"
)

// UIFlavor identifies the Dell iDRAC9 web login protocol for a target.
type UIFlavor string

const (
	// UIFlavorLegacy uses quoted User and Password headers on the iDRAC9
	// session endpoint.
	UIFlavorLegacy UIFlavor = "idrac9_legacy"
	// UIFlavorAngular uses HTTP Basic authorization and X-Oauth-Flow on the
	// iDRAC9 session endpoint.
	UIFlavorAngular UIFlavor = "idrac9_angular"
)

// AuthMode selects how idrac-proxy authenticates an upstream request path.
type AuthMode string

const (
	// AuthModeBasic injects HTTP Basic credentials for Redfish API endpoints.
	AuthModeBasic AuthMode = "basic"
	// AuthModeWebSession uses an iDRAC9 web session cookie and XSRF token.
	AuthModeWebSession AuthMode = "web_session"
)

var (
	// ErrMissingTeamDomain reports a configuration without team_domain.
	ErrMissingTeamDomain = errors.New("config missing team_domain")
	// ErrNoTargets reports a configuration containing zero targets.
	ErrNoTargets = errors.New("config must declare at least one idrac target")
	// ErrEmptyPublicHost reports a target with an empty public_host.
	ErrEmptyPublicHost = errors.New("target public_host cannot be empty")
	// ErrMissingAudience reports a target without an Access audience tag.
	ErrMissingAudience = errors.New("target missing audience")
	// ErrMissingUsername reports a target without an iDRAC username.
	ErrMissingUsername = errors.New("target missing username")
	// ErrMissingPasswordEnv reports a target without password_env.
	ErrMissingPasswordEnv = errors.New("target missing password_env")
	// ErrUnsetPasswordEnv reports a missing or empty password secret.
	ErrUnsetPasswordEnv = errors.New("target required environment variable is unset or empty")
	// ErrInvalidUpstreamURL reports a malformed or schemeless upstream_url.
	ErrInvalidUpstreamURL = errors.New("target invalid upstream_url")
	// ErrUnsupportedUIFlavor reports an unrecognized ui_flavor value.
	ErrUnsupportedUIFlavor = errors.New("target unsupported ui_flavor")
	// ErrDuplicatePublicHost reports two targets sharing one public_host.
	ErrDuplicatePublicHost = errors.New("duplicate target public_host")
	// ErrMissingToken reports a request without a Cloudflare Access JWT.
	ErrMissingToken = errors.New("missing cloudflare access jwt")
	// ErrInvalidToken reports a malformed or cryptographically invalid JWT.
	ErrInvalidToken = errors.New("invalid cloudflare access jwt")
	// ErrTokenExpired reports a JWT with an expired exp claim.
	ErrTokenExpired = errors.New("cloudflare access jwt expired")
	// ErrAudienceMismatch reports a JWT missing the expected application aud.
	ErrAudienceMismatch = errors.New("cloudflare access jwt audience mismatch")
	// ErrIssuerMismatch reports a JWT from an unexpected team issuer.
	ErrIssuerMismatch = errors.New("cloudflare access jwt issuer mismatch")
)

// TargetConfig declares one iDRAC backend routed by public hostname.
type TargetConfig struct {
	PublicHost         string   `json:"public_host"`
	UpstreamURL        string   `json:"upstream_url"`
	Audience           string   `json:"audience"`
	Username           string   `json:"username"`
	PasswordEnv        string   `json:"password_env"`
	InsecureSkipVerify bool     `json:"insecure_skip_verify"`
	UIFlavor           UIFlavor `json:"ui_flavor"`
}

// Config stores the top-level declarative configuration for idrac-proxy.
type Config struct {
	TeamDomain string         `json:"team_domain"`
	ListenAddr string         `json:"listen_addr"`
	Targets    []TargetConfig `json:"targets"`
}

// Target represents a validated, normalized iDRAC backend with resolved
// credentials.
type Target struct {
	PublicHost         string
	Upstream           *url.URL
	Audience           string
	Username           string
	Credential         string
	InsecureSkipVerify bool
	UIFlavor           UIFlavor
}

// Claims stores the verified fields extracted from a Cloudflare Access JWT.
type Claims struct {
	Email     string   `json:"email"`
	Subject   string   `json:"sub"`
	Issuer    string   `json:"iss"`
	Audiences []string `json:"aud"`
	ExpiresAt int64    `json:"exp"`
	NotBefore int64    `json:"nbf"`
}

// Session stores an active Dell iDRAC9 web session cookie and XSRF token.
type Session struct {
	CookieName  string
	CookieValue string
	XSRFToken   string
	ExpiresAt   time.Time
}

// TokenVerifier validates Cloudflare Access JWT assertions against an
// expected audience.
type TokenVerifier interface {
	Verify(ctx context.Context, rawToken string, expectedAudience string) (*Claims, error)
}

// SessionIssuer creates authenticated Dell iDRAC9 web sessions for a target.
type SessionIssuer interface {
	IssueSession(ctx context.Context, target Target) (*Session, error)
}

// SecretReader reads secret values by environment or secret key name.
type SecretReader interface {
	ReadSecret(name string) string
}

// Clock provides the current time for expiration and cache checks.
type Clock interface {
	Now() time.Time
}

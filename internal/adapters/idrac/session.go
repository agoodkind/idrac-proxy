// Package idrac implements Dell iDRAC9 web session issuance and reverse-proxy
// HTTP and WebSocket forwarding backed by internal/core policy.
package idrac

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/agoodkind/idrac-proxy/internal/core"
)

const (
	dialTimeout         = 15 * time.Second
	dialKeepAlive       = 30 * time.Second
	tlsHandshakeTimeout = 10 * time.Second
	sessionRequestPath  = "/sysmgmt/2015/bmc/session"
	defaultSessionTTL   = 15 * time.Minute
)

var (
	// ErrSessionHTTPStatus reports an unexpected HTTP status from the iDRAC
	// session endpoint.
	ErrSessionHTTPStatus = errors.New("unexpected idrac session http status")
	// ErrSessionAuthFailed reports a nonzero authResult in the iDRAC session
	// response.
	ErrSessionAuthFailed = errors.New("idrac session authentication rejected")
	// ErrSessionCookieMissing reports a session response missing the
	// -http-session- cookie.
	ErrSessionCookieMissing = errors.New("idrac session response missing session cookie")
	// ErrSessionXSRFMissing reports a session response missing the
	// XSRF-TOKEN header.
	ErrSessionXSRFMissing = errors.New("idrac session response missing xsrf token")
)

type sessionResponseBody struct {
	AuthResult int `json:"authResult"`
}

type systemClock struct{}

func (systemClock) Now() time.Time {
	return time.Now()
}

// SessionClient implements core.SessionIssuer against Dell iDRAC9 hosts.
type SessionClient struct {
	httpClient *http.Client
	clock      core.Clock
}

// NewSessionClient constructs a SessionClient backed by transport and clock.
//
// Passing a nil clock falls back to wall-clock time.
//
// Example issued session cookie name:
//
//	"-http-session-"
func NewSessionClient(transport http.RoundTripper, clock core.Clock) *SessionClient {
	if clock == nil {
		clock = systemClock{}
	}

	return &SessionClient{
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   dialTimeout,
		},
		clock: clock,
	}
}

// IssueSession authenticates against POST /sysmgmt/2015/bmc/session using
// target.UIFlavor and returns the resulting cookie and XSRF token.
//
// Legacy iDRAC9 targets send quoted User and Password headers while Angular
// iDRAC9 targets send HTTP Basic authorization and X-Oauth-Flow.
//
// Example issued session:
//
//	core.Session{
//	  CookieName:  "-http-session-",
//	  CookieValue: "session-token",
//	  XSRFToken:   "xsrf-token",
//	}
func (c *SessionClient) IssueSession(
	ctx context.Context,
	target core.Target,
) (*core.Session, error) {
	sessionURL := target.Upstream.Scheme + "://" + target.Upstream.Host + sessionRequestPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sessionURL, nil)
	if err != nil {
		slog.Error("build idrac session request failed", "host", target.PublicHost, "error", err)

		return nil, fmt.Errorf("build idrac session request: %w", err)
	}

	if err := applySessionHeaders(req, target); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		slog.Error("request idrac session failed", "host", target.PublicHost, "error", err)

		return nil, fmt.Errorf("request idrac session: %w", err)
	}

	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		slog.Error(
			"unexpected idrac session status",
			"host",
			target.PublicHost,
			"status",
			resp.StatusCode,
			"err",
			ErrSessionHTTPStatus,
		)

		return nil, fmt.Errorf("%w: %d", ErrSessionHTTPStatus, resp.StatusCode)
	}

	var body sessionResponseBody
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		slog.Error("decode idrac session response failed", "host", target.PublicHost, "error", err)

		return nil, fmt.Errorf("decode idrac session response: %w", err)
	}

	if body.AuthResult != 0 {
		slog.Error(
			"idrac session auth rejected",
			"host",
			target.PublicHost,
			"auth_result",
			body.AuthResult,
			"err",
			ErrSessionAuthFailed,
		)

		return nil, fmt.Errorf("%w: authResult=%d", ErrSessionAuthFailed, body.AuthResult)
	}

	cookieName := core.SessionCookieName()
	cookieValue := ""

	for _, cookie := range resp.Cookies() {
		if cookie.Name == cookieName {
			cookieValue = strings.TrimSpace(cookie.Value)

			break
		}
	}

	if cookieValue == "" {
		return nil, ErrSessionCookieMissing
	}

	xsrf := strings.TrimSpace(resp.Header.Get("Xsrf-Token"))
	if xsrf == "" {
		return nil, ErrSessionXSRFMissing
	}

	return &core.Session{
		CookieName:  cookieName,
		CookieValue: cookieValue,
		XSRFToken:   xsrf,
		ExpiresAt:   c.clock.Now().Add(defaultSessionTTL),
	}, nil
}

func applySessionHeaders(req *http.Request, target core.Target) error {
	switch target.UIFlavor {
	case core.UIFlavorAngular:
		basic := "Basic " + base64.StdEncoding.EncodeToString(
			[]byte(target.Username+":"+target.Credential),
		)
		req.Header.Set("Authorization", basic)
		req.Header.Set("X-Oauth-Flow", "0")

		return nil
	case core.UIFlavorLegacy:
		req.Header.Set("User", `"`+target.Username+`"`)
		req.Header.Set("Password", `"`+target.Credential+`"`)

		return nil
	default:
		slog.Error(
			"unsupported idrac ui_flavor",
			"host",
			target.PublicHost,
			"flavor",
			target.UIFlavor,
			"err",
			core.ErrUnsupportedUIFlavor,
		)

		return fmt.Errorf("%w: %q", core.ErrUnsupportedUIFlavor, target.UIFlavor)
	}
}

func newUpstreamTransport(insecureSkipVerify bool) *http.Transport {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if insecureSkipVerify {
		tlsConfig.InsecureSkipVerify = true // #nosec G402 -- operator-configured iDRAC self-signed TLS option
	}

	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: dialKeepAlive,
		}).DialContext,
		TLSHandshakeTimeout: tlsHandshakeTimeout,
		TLSClientConfig:     tlsConfig,
	}
}

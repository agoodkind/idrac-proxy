package core

import (
	"errors"
	"net/url"
	"testing"
	"time"
)

type mapSecrets map[string]string

func (m mapSecrets) ReadSecret(name string) string {
	return m[name]
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url %q: %v", raw, err)
	}

	return parsed
}

func TestValidateConfig(t *testing.T) {
	const (
		r640EnvName = "TEST_IDRAC_HOST_A_ENV"
		xr11EnvName = "TEST_IDRAC_HOST_B_ENV"
	)

	secrets := mapSecrets{
		r640EnvName: "fixture-value-a",
		xr11EnvName: "fixture-value-b",
	}

	listenAddr, targets, err := ValidateConfig(
		Config{
			TeamDomain: "goodkind-io.cloudflareaccess.com",
			Targets: []TargetConfig{
				{
					PublicHost:  "Collingwood-R640-1-iDRAC.infra.goodkind.io",
					UpstreamURL: "https://idrac.r640.management.collingwood.goodkind.io",
					Audience:    "aud-r640",
					Username:    "root",
					PasswordEnv: r640EnvName,
				},
				{
					PublicHost:  "collingwood-xr11-1-idrac.infra.goodkind.io",
					UpstreamURL: "https://idrac.xr11.management.collingwood.goodkind.io",
					Audience:    "aud-xr11",
					Username:    "root",
					PasswordEnv: xr11EnvName,
					UIFlavor:    UIFlavorAngular,
				},
			},
		},
		secrets,
	)
	if err != nil {
		t.Fatalf("ValidateConfig failed: %v", err)
	}

	if listenAddr != ":8080" {
		t.Fatalf("listenAddr = %q, want :8080", listenAddr)
	}

	r640 := targets["collingwood-r640-1-idrac.infra.goodkind.io"]
	if r640.UIFlavor != UIFlavorLegacy {
		t.Fatalf("r640 default UIFlavor = %q, want %q", r640.UIFlavor, UIFlavorLegacy)
	}

	xr11 := targets["collingwood-xr11-1-idrac.infra.goodkind.io"]
	if xr11.UIFlavor != UIFlavorAngular {
		t.Fatalf("xr11 UIFlavor = %q, want %q", xr11.UIFlavor, UIFlavorAngular)
	}

	_, _, err = ValidateConfig(
		Config{
			TeamDomain: "goodkind-io.cloudflareaccess.com",
			Targets: []TargetConfig{
				{
					PublicHost:  "collingwood-r640-1-idrac.infra.goodkind.io",
					UpstreamURL: "https://idrac.r640.management.collingwood.goodkind.io",
					Audience:    "aud-r640",
					Username:    "root",
					PasswordEnv: r640EnvName,
					UIFlavor:    UIFlavor("unknown"),
				},
			},
		},
		secrets,
	)
	if !errors.Is(err, ErrUnsupportedUIFlavor) {
		t.Fatalf("expected ErrUnsupportedUIFlavor, got %v", err)
	}
}

func TestHeaderRewritesAndAuthPolicy(t *testing.T) {
	target := Target{
		PublicHost: "collingwood-r640-1-idrac.infra.goodkind.io",
		Upstream:   mustURL(t, "https://idrac.r640.management.collingwood.goodkind.io"),
	}

	gotLoc := RewriteLocation(
		"https://idrac.r640.management.collingwood.goodkind.io/restgui/start.html?x=1",
		target,
	)
	wantLoc := "https://collingwood-r640-1-idrac.infra.goodkind.io/restgui/start.html?x=1"
	if gotLoc != wantLoc {
		t.Fatalf("RewriteLocation = %q, want %q", gotLoc, wantLoc)
	}

	externalLoc := RewriteLocation("https://example.com/help", target)
	if externalLoc != "https://example.com/help" {
		t.Fatalf("external RewriteLocation modified: %q", externalLoc)
	}

	gotOrigin := RewriteOrigin("https://collingwood-r640-1-idrac.infra.goodkind.io", target)
	if gotOrigin != "https://idrac.r640.management.collingwood.goodkind.io" {
		t.Fatalf("RewriteOrigin = %q", gotOrigin)
	}

	gotReferer := RewriteReferer(
		"https://collingwood-r640-1-idrac.infra.goodkind.io/restgui/index.html",
		target,
	)
	if gotReferer != "https://idrac.r640.management.collingwood.goodkind.io/restgui/index.html" {
		t.Fatalf("RewriteReferer = %q", gotReferer)
	}

	gotCookie := SanitizeSetCookie(
		"-http-session-=abc123; Path=/; Domain=idrac.r640.management.collingwood.goodkind.io; Secure; HttpOnly",
	)
	wantCookie := "-http-session-=abc123; Path=/; Secure; HttpOnly"
	if gotCookie != wantCookie {
		t.Fatalf("SanitizeSetCookie = %q, want %q", gotCookie, wantCookie)
	}

	if SelectAuthMode("/redfish/v1/Managers") != AuthModeBasic {
		t.Fatalf("expected AuthModeBasic for /redfish/v1/Managers")
	}

	if SelectAuthMode("/sysmgmt/2015/bmc/info") != AuthModeWebSession {
		t.Fatalf("expected AuthModeWebSession for /sysmgmt/2015/bmc/info")
	}

	if !ShouldBootstrapSession("GET", "/", "", false) {
		t.Fatalf("expected GET / to bootstrap session")
	}

	if !ShouldBootstrapSession("GET", "/restgui/start.html", "", true) {
		t.Fatalf("expected GET /restgui/start.html to bootstrap session")
	}

	if ShouldBootstrapSession("GET", "/restgui/index.html", "xsrf123", true) {
		t.Fatalf("expected authenticated /restgui/index.html?xsrf123 not to re-bootstrap")
	}

	if !ShouldBootstrapSession("GET", "/restgui/index.html", "", true) {
		t.Fatalf("expected /restgui/index.html without query token to bootstrap")
	}
}

func TestIsSessionValid(t *testing.T) {
	now := time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC)
	valid := &Session{
		CookieName:  SessionCookieName(),
		CookieValue: "sess-1",
		XSRFToken:   "xsrf-1",
		ExpiresAt:   now.Add(5 * time.Minute),
	}
	if !IsSessionValid(valid, now) {
		t.Fatalf("expected valid session")
	}

	expiring := &Session{
		CookieName:  SessionCookieName(),
		CookieValue: "sess-1",
		XSRFToken:   "xsrf-1",
		ExpiresAt:   now.Add(10 * time.Second),
	}
	if IsSessionValid(expiring, now) {
		t.Fatalf("expected session within expiry margin to be invalid")
	}
}

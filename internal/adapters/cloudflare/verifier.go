// Package cloudflare verifies Cloudflare Access RS256 JWT assertions using
// Cloudflare published JWKS keys.
package cloudflare

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/agoodkind/idrac-proxy/internal/core"
)

const (
	defaultHTTPTimeout   = 10 * time.Second
	jwtSegmentCount      = 3
	notBeforeSkewSeconds = 60
	minRefreshInterval   = 30 * time.Second
)

var (
	// ErrJWKSStatus reports a non-200 HTTP response from the JWKS endpoint.
	ErrJWKSStatus = errors.New("unexpected jwks http status")
	// ErrEmptyJWKS reports a JWKS payload containing zero RSA signing keys.
	ErrEmptyJWKS = errors.New("jwks response contained zero rsa keys")
	// ErrRSAExponentOverflow reports an RSA public exponent outside int64.
	ErrRSAExponentOverflow = errors.New("rsa exponent exceeds int64")
)

type jwtHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
}

type jwkKey struct {
	KeyID     string `json:"kid"`
	KeyType   string `json:"kty"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
	Algorithm string `json:"alg"`
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type systemClock struct{}

func (systemClock) Now() time.Time {
	return time.Now()
}

// Verifier validates Cloudflare Access RS256 JWTs against cached JWKS keys.
type Verifier struct {
	issuer     string
	certsURL   string
	httpClient *http.Client
	clock      core.Clock

	mu          sync.RWMutex
	keys        map[string]*rsa.PublicKey
	lastRefresh time.Time
}

// NewVerifier creates a Cloudflare Access JWT verifier for teamDomain.
//
// It normalizes the domain into an HTTPS issuer URL and configures the JWKS
// certs endpoint with a default HTTP client and clock when omitted.
//
// Example teamDomain input:
//
//	"goodkind-io.cloudflareaccess.com"
func NewVerifier(teamDomain string, httpClient *http.Client, clock core.Clock) *Verifier {
	normalized := strings.TrimPrefix(
		strings.TrimSuffix(strings.TrimSpace(teamDomain), "/"),
		"https://",
	)
	issuer := "https://" + normalized
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}

	if clock == nil {
		clock = systemClock{}
	}

	return &Verifier{
		issuer:     issuer,
		certsURL:   issuer + "/cdn-cgi/access/certs",
		httpClient: httpClient,
		clock:      clock,
		keys:       make(map[string]*rsa.PublicKey),
	}
}

// ExtractToken reads the Cloudflare Access JWT from a request.
//
// It checks Cf-Access-Jwt-Assertion first and falls back to the
// CF_Authorization cookie when the header is absent or empty.
//
// Example return value when Cf-Access-Jwt-Assertion is present:
//
//	"header.payload.signature"
func ExtractToken(request *http.Request) string {
	if token := strings.TrimSpace(request.Header.Get("Cf-Access-Jwt-Assertion")); token != "" {
		return token
	}

	cookie, err := request.Cookie("CF_Authorization")
	if err != nil {
		return ""
	}

	return strings.TrimSpace(cookie.Value)
}

// Verify parses and validates a Cloudflare Access JWT against expectedAudience.
//
// It checks the RS256 signature against cached JWKS keys, validates issuer and
// expiration bounds, and confirms expectedAudience appears in aud.
//
// Example verified claims result:
//
//	core.Claims{
//	  Email:     "alex@goodkind.io",
//	  Issuer:    "https://goodkind-io.cloudflareaccess.com",
//	  Audiences: []string{"aud-r640"},
//	}
func (v *Verifier) Verify(
	ctx context.Context,
	rawToken string,
	expectedAudience string,
) (*core.Claims, error) {
	if rawToken == "" {
		return nil, core.ErrMissingToken
	}

	parts := strings.Split(rawToken, ".")
	if len(parts) != jwtSegmentCount {
		slog.Warn("reject jwt with wrong segment count", "segments", len(parts))

		return nil, fmt.Errorf("%w: expected 3 segments", core.ErrInvalidToken)
	}

	header, err := unmarshalHeader(parts[0])
	if err != nil {
		slog.Warn("reject jwt with invalid header", "error", err)

		return nil, err
	}

	claims, err := unmarshalClaims(parts[1])
	if err != nil {
		slog.Warn("reject jwt with invalid payload", "error", err)

		return nil, err
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		slog.Warn("reject jwt with invalid signature encoding", "error", err)

		return nil, fmt.Errorf("%w: decode signature: %w", core.ErrInvalidToken, err)
	}

	pubKey, err := v.getKey(ctx, header.KeyID)
	if err != nil {
		slog.Warn("reject jwt with unresolved key", "kid", header.KeyID, "error", err)

		return nil, err
	}

	signedInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signedInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		slog.Warn("reject jwt with invalid rsa signature", "kid", header.KeyID, "error", err)

		return nil, fmt.Errorf("%w: signature verification failed: %w", core.ErrInvalidToken, err)
	}

	if claims.Issuer != v.issuer {
		slog.Warn("reject jwt with mismatched issuer", "got", claims.Issuer, "want", v.issuer)

		return nil, fmt.Errorf(
			"%w: got %q, want %q",
			core.ErrIssuerMismatch,
			claims.Issuer,
			v.issuer,
		)
	}

	nowUnix := v.clock.Now().Unix()
	if claims.ExpiresAt <= nowUnix {
		return nil, core.ErrTokenExpired
	}

	if claims.NotBefore > 0 && claims.NotBefore > nowUnix+notBeforeSkewSeconds {
		slog.Warn("reject jwt not yet valid", "nbf", claims.NotBefore, "now", nowUnix)

		return nil, fmt.Errorf("%w: token not yet valid", core.ErrInvalidToken)
	}

	if !slices.Contains(claims.Audiences, expectedAudience) {
		return nil, core.ErrAudienceMismatch
	}

	return claims, nil
}

func unmarshalHeader(segment string) (*jwtHeader, error) {
	headerBytes, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		slog.Warn("decode jwt header failed", "err", err)

		return nil, fmt.Errorf("%w: decode header: %w", core.ErrInvalidToken, err)
	}

	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		slog.Warn("parse jwt header failed", "err", err)

		return nil, fmt.Errorf("%w: parse header: %w", core.ErrInvalidToken, err)
	}

	if header.Algorithm != "RS256" || header.KeyID == "" {
		slog.Warn("unsupported jwt header", "alg", header.Algorithm)

		return nil, fmt.Errorf(
			"%w: unsupported alg %q or empty kid",
			core.ErrInvalidToken,
			header.Algorithm,
		)
	}

	return &header, nil
}

func unmarshalClaims(segment string) (*core.Claims, error) {
	payloadBytes, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		slog.Warn("decode jwt payload failed", "err", err)

		return nil, fmt.Errorf("%w: decode payload: %w", core.ErrInvalidToken, err)
	}

	var claims core.Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		slog.Warn("parse jwt payload failed", "err", err)

		return nil, fmt.Errorf("%w: parse payload: %w", core.ErrInvalidToken, err)
	}

	return &claims, nil
}

func (v *Verifier) getKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.RLock()
	key, found := v.keys[kid]
	v.mu.RUnlock()
	if found {
		return key, nil
	}

	if err := v.refreshKeys(ctx); err != nil {
		slog.Error("refresh jwks failed", "kid", kid, "error", err)

		return nil, err
	}

	v.mu.RLock()
	key, found = v.keys[kid]
	v.mu.RUnlock()
	if !found {
		slog.Warn("unknown jwk key id after refresh", "kid", kid)

		return nil, fmt.Errorf("%w: unknown key id %q", core.ErrInvalidToken, kid)
	}

	return key, nil
}

func (v *Verifier) refreshKeys(ctx context.Context) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := v.clock.Now()
	if !v.lastRefresh.IsZero() && now.Sub(v.lastRefresh) < minRefreshInterval &&
		len(v.keys) > 0 {
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.certsURL, nil)
	if err != nil {
		slog.Error("build jwks request failed", "url", v.certsURL, "error", err)

		return fmt.Errorf("build jwks request: %w", err)
	}

	resp, err := v.httpClient.Do(req)
	if err != nil {
		slog.Error("fetch jwks failed", "url", v.certsURL, "error", err)

		return fmt.Errorf("fetch jwks: %w", err)
	}

	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		slog.Error("unexpected jwks http status", "status", resp.StatusCode, "err", ErrJWKSStatus)

		return fmt.Errorf("%w: %d", ErrJWKSStatus, resp.StatusCode)
	}

	var body jwksResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		slog.Error("decode jwks payload failed", "error", err)

		return fmt.Errorf("decode jwks: %w", err)
	}

	parsed := make(map[string]*rsa.PublicKey, len(body.Keys))
	for _, key := range body.Keys {
		if key.KeyType != "RSA" || key.KeyID == "" {
			continue
		}

		pub, err := unmarshalRSAPublicKey(key.Modulus, key.Exponent)
		if err != nil {
			slog.Error("parse jwk failed", "kid", key.KeyID, "error", err)

			return fmt.Errorf("parse jwk %q: %w", key.KeyID, err)
		}

		parsed[key.KeyID] = pub
	}

	if len(parsed) == 0 {
		slog.Error("jwks response contained zero rsa keys", "url", v.certsURL, "err", ErrEmptyJWKS)

		return ErrEmptyJWKS
	}

	v.keys = parsed
	v.lastRefresh = now

	return nil
}

func unmarshalRSAPublicKey(modulusStr string, exponentStr string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(modulusStr)
	if err != nil {
		slog.Warn("decode rsa modulus failed", "err", err)

		return nil, fmt.Errorf("decode rsa modulus: %w", err)
	}

	eBytes, err := base64.RawURLEncoding.DecodeString(exponentStr)
	if err != nil {
		slog.Warn("decode rsa exponent failed", "err", err)

		return nil, fmt.Errorf("decode rsa exponent: %w", err)
	}

	modulus := new(big.Int).SetBytes(nBytes)
	exponent := new(big.Int).SetBytes(eBytes)
	if !exponent.IsInt64() {
		return nil, ErrRSAExponentOverflow
	}

	return &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}, nil
}

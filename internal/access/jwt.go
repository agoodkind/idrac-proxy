// Package access verifies Cloudflare Access JWT assertions using Cloudflare's published JWKS.
package access

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	ErrMissingToken     = errors.New("missing Cloudflare Access JWT")
	ErrInvalidToken     = errors.New("invalid Cloudflare Access JWT")
	ErrTokenExpired     = errors.New("Cloudflare Access JWT expired")
	ErrAudienceMismatch = errors.New("Cloudflare Access JWT audience mismatch")
	ErrIssuerMismatch   = errors.New("Cloudflare Access JWT issuer mismatch")
)

// Claims contains the verified fields extracted from a Cloudflare Access JWT.
type Claims struct {
	Email     string   `json:"email"`
	Subject   string   `json:"sub"`
	Issuer    string   `json:"iss"`
	Audiences []string `json:"aud"`
	ExpiresAt int64    `json:"exp"`
	NotBefore int64    `json:"nbf"`
}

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

// Verifier validates Cloudflare Access RS256 JWT assertions against cached JWKS keys.
type Verifier struct {
	issuer     string
	certsURL   string
	httpClient *http.Client
	now        func() time.Time

	mu          sync.RWMutex
	keys        map[string]*rsa.PublicKey
	lastRefresh time.Time
}

// NewVerifier creates a Cloudflare Access JWT verifier for the given team domain (for example goodkind.cloudflareaccess.com).
func NewVerifier(teamDomain string, httpClient *http.Client) *Verifier {
	normalized := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(teamDomain), "/"), "https://")
	issuer := "https://" + normalized
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &Verifier{
		issuer:     issuer,
		certsURL:   issuer + "/cdn-cgi/access/certs",
		httpClient: httpClient,
		now:        time.Now,
		keys:       make(map[string]*rsa.PublicKey),
	}
}

// SetClock overrides the clock used for expiration checks in tests.
func (v *Verifier) SetClock(fn func() time.Time) {
	v.now = fn
}

// SetCertsURL overrides the JWKS endpoint URL in tests.
func (v *Verifier) SetCertsURL(url string) {
	v.certsURL = url
}

// ExtractToken reads the Cloudflare Access JWT from the Cf-Access-Jwt-Assertion header or CF_Authorization cookie.
func ExtractToken(r *http.Request) string {
	if token := strings.TrimSpace(r.Header.Get("Cf-Access-Jwt-Assertion")); token != "" {
		return token
	}
	cookie, err := r.Cookie("CF_Authorization")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(cookie.Value)
}

// Verify parses and validates a Cloudflare Access JWT against expectedAudience.
func (v *Verifier) Verify(ctx context.Context, rawToken string, expectedAudience string) (*Claims, error) {
	if rawToken == "" {
		return nil, ErrMissingToken
	}

	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 segments", ErrInvalidToken)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: decode header: %v", ErrInvalidToken, err)
	}
	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("%w: parse header: %v", ErrInvalidToken, err)
	}
	if header.Algorithm != "RS256" || header.KeyID == "" {
		return nil, fmt.Errorf("%w: unsupported alg %q or empty kid", ErrInvalidToken, header.Algorithm)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: decode payload: %v", ErrInvalidToken, err)
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: parse payload: %v", ErrInvalidToken, err)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: decode signature: %v", ErrInvalidToken, err)
	}

	pubKey, err := v.getKey(ctx, header.KeyID)
	if err != nil {
		return nil, err
	}

	signedInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signedInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return nil, fmt.Errorf("%w: signature verification failed", ErrInvalidToken)
	}

	if claims.Issuer != v.issuer {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrIssuerMismatch, claims.Issuer, v.issuer)
	}

	nowUnix := v.now().Unix()
	if claims.ExpiresAt <= nowUnix {
		return nil, ErrTokenExpired
	}
	if claims.NotBefore > 0 && claims.NotBefore > nowUnix+60 {
		return nil, fmt.Errorf("%w: token not yet valid", ErrInvalidToken)
	}

	if !slices.Contains(claims.Audiences, expectedAudience) {
		return nil, ErrAudienceMismatch
	}

	return &claims, nil
}

func (v *Verifier) getKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.RLock()
	key, ok := v.keys[kid]
	v.mu.RUnlock()
	if ok {
		return key, nil
	}

	if err := v.refreshKeys(ctx); err != nil {
		return nil, err
	}

	v.mu.RLock()
	key, ok = v.keys[kid]
	v.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: unknown key id %q", ErrInvalidToken, kid)
	}
	return key, nil
}

func (v *Verifier) refreshKeys(ctx context.Context) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.lastRefresh.IsZero() && v.now().Sub(v.lastRefresh) < 30*time.Second && len(v.keys) > 0 {
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.certsURL, nil)
	if err != nil {
		return fmt.Errorf("build JWKS request: %w", err)
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch JWKS: unexpected HTTP status %d", resp.StatusCode)
	}

	var body jwksResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return fmt.Errorf("decode JWKS: %w", err)
	}

	parsed := make(map[string]*rsa.PublicKey, len(body.Keys))
	for _, key := range body.Keys {
		if key.KeyType != "RSA" || key.KeyID == "" {
			continue
		}
		pub, err := parseRSAPublicKey(key.Modulus, key.Exponent)
		if err != nil {
			return fmt.Errorf("parse JWK %q: %w", key.KeyID, err)
		}
		parsed[key.KeyID] = pub
	}
	if len(parsed) == 0 {
		return errors.New("JWKS response contained zero RSA keys")
	}

	v.keys = parsed
	v.lastRefresh = v.now()
	return nil
}

func parseRSAPublicKey(nStr string, eStr string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, err
	}
	n := new(big.Int).SetBytes(nBytes)
	e := new(big.Int).SetBytes(eBytes)
	if !e.IsInt64() {
		return nil, errors.New("RSA exponent exceeds int64")
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

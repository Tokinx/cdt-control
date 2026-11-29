package gcp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultTokenURI = "https://oauth2.googleapis.com/token"
	oauthScope      = "https://www.googleapis.com/auth/compute https://www.googleapis.com/auth/monitoring.read"
	jwtGrantType    = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	tokenRefreshPad = 5 * time.Minute
)

// ServiceAccountKey holds the parsed fields from a Google Cloud service account JSON key.
type ServiceAccountKey struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	ClientEmail  string `json:"client_email"`
	TokenURI     string `json:"token_uri"`
}

type cachedToken struct {
	accessToken string
	expiry      time.Time
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

type jwtClaims struct {
	Iss   string `json:"iss"`
	Scope string `json:"scope"`
	Aud   string `json:"aud"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
}

type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int64  `json:"expires_in"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// ParseServiceAccountJSON parses and validates a GCP service account JSON key string.
// It tolerates UTF-8 BOM prefixes and accidental raw newlines inside string literals
// (e.g. from copying terminal-wrapped `cat` output or pasting multi-line PEM keys).
func ParseServiceAccountJSON(raw string) (ServiceAccountKey, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return ServiceAccountKey{}, errors.New("service account JSON is empty")
	}

	candidates := []string{
		trimmed,
		sanitizeJSONStringNewlines(trimmed, false),
		sanitizeJSONStringNewlines(trimmed, true),
	}

	var firstErr error
	for i, candidate := range candidates {
		if i > 0 && candidate == trimmed {
			continue
		}
		key, err := parseAndValidateServiceAccountJSON(candidate)
		if err == nil {
			return key, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return ServiceAccountKey{}, firstErr
}

func parseAndValidateServiceAccountJSON(raw string) (ServiceAccountKey, error) {
	var key ServiceAccountKey
	if err := json.Unmarshal([]byte(raw), &key); err != nil {
		return ServiceAccountKey{}, fmt.Errorf("invalid service account JSON: %w", err)
	}

	key.Type = strings.TrimSpace(key.Type)
	key.ProjectID = strings.TrimSpace(key.ProjectID)
	key.PrivateKeyID = strings.TrimSpace(key.PrivateKeyID)
	key.ClientEmail = strings.TrimSpace(key.ClientEmail)
	key.TokenURI = strings.TrimSpace(key.TokenURI)

	if key.Type != "service_account" {
		return ServiceAccountKey{}, fmt.Errorf("invalid service account type %q: expected \"service_account\"", key.Type)
	}
	if key.ProjectID == "" {
		return ServiceAccountKey{}, errors.New("service account JSON missing project_id")
	}
	if key.ClientEmail == "" {
		return ServiceAccountKey{}, errors.New("service account JSON missing client_email")
	}
	if strings.TrimSpace(key.PrivateKey) == "" {
		return ServiceAccountKey{}, errors.New("service account JSON missing private_key")
	}

	if _, err := parseRSAPrivateKey(key.PrivateKey); err != nil {
		return ServiceAccountKey{}, fmt.Errorf("invalid service account private_key: %w", err)
	}

	if key.TokenURI == "" {
		key.TokenURI = defaultTokenURI
	}
	return key, nil
}

// sanitizeJSONStringNewlines repairs raw CR/LF bytes inside JSON double-quoted string literals.
// When escape is false, raw newlines are dropped (rejoining terminal-wrapped lines);
// when escape is true, raw LF bytes are converted to `\n` escape sequences.
func sanitizeJSONStringNewlines(raw string, escape bool) string {
	var b strings.Builder
	b.Grow(len(raw))
	inString := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			b.WriteByte(c)
			continue
		}
		if escaped {
			escaped = false
			b.WriteByte(c)
			continue
		}
		switch c {
		case '\\':
			escaped = true
			b.WriteByte(c)
		case '"':
			inString = false
			b.WriteByte(c)
		case '\r':
			// Drop bare CR characters inside string literals.
		case '\n':
			if escape {
				b.WriteString(`\n`)
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func parseRSAPrivateKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}

	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("expected RSA private key in PKCS#8 PEM, got %T", parsed)
		}
		return rsaKey, nil
	}

	rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key as PKCS#8 or PKCS#1 RSA: %w", err)
	}
	return rsaKey, nil
}

func createSignedJWT(key ServiceAccountKey, priv *rsa.PrivateKey, tokenURI string, now time.Time) (string, error) {
	hdrBytes, err := json.Marshal(jwtHeader{
		Alg: "RS256",
		Typ: "JWT",
		Kid: strings.TrimSpace(key.PrivateKeyID),
	})
	if err != nil {
		return "", fmt.Errorf("marshal JWT header: %w", err)
	}

	iat := now.Unix()
	claimsBytes, err := json.Marshal(jwtClaims{
		Iss:   key.ClientEmail,
		Scope: oauthScope,
		Aud:   tokenURI,
		Iat:   iat,
		Exp:   iat + 3600,
	})
	if err != nil {
		return "", fmt.Errorf("marshal JWT claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign JWT assertion: %w", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func tokenCacheKey(key ServiceAccountKey) string {
	return strings.TrimSpace(key.ProjectID) + "|" +
		strings.TrimSpace(key.ClientEmail) + "|" +
		strings.TrimSpace(key.PrivateKeyID)
}

func (c *Client) getAccessToken(ctx context.Context, key ServiceAccountKey) (string, error) {
	if strings.TrimSpace(key.ClientEmail) == "" {
		return "", errors.New("gcp service account missing client_email")
	}
	if strings.TrimSpace(key.PrivateKey) == "" {
		return "", errors.New("gcp service account missing private_key")
	}

	cacheKey := tokenCacheKey(key)
	now := time.Now()

	c.tokenMu.RLock()
	if entry, ok := c.tokenCache[cacheKey]; ok && now.Before(entry.expiry.Add(-tokenRefreshPad)) {
		token := entry.accessToken
		c.tokenMu.RUnlock()
		return token, nil
	}
	c.tokenMu.RUnlock()

	priv, err := parseRSAPrivateKey(key.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("invalid service account private key: %w", err)
	}

	tokenURI := strings.TrimSpace(key.TokenURI)
	if tokenURI == "" {
		tokenURI = defaultTokenURI
	}

	assertion, err := createSignedJWT(key, priv, tokenURI, now)
	if err != nil {
		return "", err
	}

	form := url.Values{}
	form.Set("grant_type", jwtGrantType)
	form.Set("assertion", assertion)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.getHTTPClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read token response: %w", err)
	}

	var tok tokenResponse
	_ = json.Unmarshal(bodyBytes, &tok)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(tok.ErrorDescription)
		if msg == "" {
			msg = strings.TrimSpace(tok.Error)
		}
		if msg == "" {
			msg = strings.TrimSpace(string(bodyBytes))
		}
		return "", &APIError{
			HTTPStatus: resp.StatusCode,
			Status:     tok.Error,
			Message:    msg,
		}
	}

	if tok.AccessToken == "" {
		return "", errors.New("oauth2 token response missing access_token")
	}

	expiresIn := tok.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	expiry := now.Add(time.Duration(expiresIn) * time.Second)

	c.tokenMu.Lock()
	c.tokenCache[cacheKey] = cachedToken{
		accessToken: tok.AccessToken,
		expiry:      expiry,
	}
	c.tokenMu.Unlock()

	return tok.AccessToken, nil
}

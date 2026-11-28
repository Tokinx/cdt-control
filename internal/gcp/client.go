package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultComputeBase    = "https://compute.googleapis.com/compute/v1"
	defaultMonitoringBase = "https://monitoring.googleapis.com/v3"
	maxResponseBodyBytes  = 16 << 20
)

// ErrNotFound is returned (wrapped) when a GCP resource responds with HTTP 404.
var ErrNotFound = errors.New("gcp resource not found")

// APIError represents an HTTP/JSON error returned by Google Cloud APIs.
type APIError struct {
	HTTPStatus int
	Code       int
	Status     string
	Message    string
}

func (e *APIError) Error() string {
	switch {
	case e.Status != "" && e.Code != 0:
		return fmt.Sprintf("gcp api error (http %d, code %d, status %s): %s", e.HTTPStatus, e.Code, e.Status, e.Message)
	case e.Code != 0:
		return fmt.Sprintf("gcp api error (http %d, code %d): %s", e.HTTPStatus, e.Code, e.Message)
	case e.Status != "":
		return fmt.Sprintf("gcp api error (http %d, status %s): %s", e.HTTPStatus, e.Status, e.Message)
	default:
		return fmt.Sprintf("gcp api error (http %d): %s", e.HTTPStatus, e.Message)
	}
}

// Unwrap lets callers match HTTP 404 errors with errors.Is(err, ErrNotFound).
func (e *APIError) Unwrap() error {
	if e != nil && e.HTTPStatus == http.StatusNotFound {
		return ErrNotFound
	}
	return nil
}

// Client calls Google Cloud Compute Engine and Cloud Monitoring REST APIs using only Go stdlib.
type Client struct {
	mu             sync.RWMutex
	httpClient     *http.Client
	computeBase    string
	monitoringBase string

	tokenMu    sync.RWMutex
	tokenCache map[string]cachedToken

	mtMu             sync.RWMutex
	machineTypeCache map[string]machineTypeSpec

	egressMu    sync.RWMutex
	egressCache map[string]cachedEgress
}

// NewClient constructs a reusable GCP REST client with proxy support, HTTP/2, and 20s timeout.
func NewClient() *Client {
	return &Client{
		httpClient: &http.Client{
			Timeout: 20 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   10 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				ForceAttemptHTTP2:   true,
				MaxIdleConns:        20,
				IdleConnTimeout:     90 * time.Second,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
		computeBase:      defaultComputeBase,
		monitoringBase:   defaultMonitoringBase,
		tokenCache:       make(map[string]cachedToken),
		machineTypeCache: make(map[string]machineTypeSpec),
		egressCache:      make(map[string]cachedEgress),
	}
}

// SetHTTPClient replaces the underlying HTTP client.
func (c *Client) SetHTTPClient(hc *http.Client) {
	if hc == nil {
		return
	}
	c.mu.Lock()
	c.httpClient = hc
	c.mu.Unlock()
}

// SetBaseURLs overrides the Compute Engine and/or Cloud Monitoring API base URLs.
func (c *Client) SetBaseURLs(computeBase, monitoringBase string) {
	c.mu.Lock()
	if strings.TrimSpace(computeBase) != "" {
		c.computeBase = strings.TrimRight(strings.TrimSpace(computeBase), "/")
	}
	if strings.TrimSpace(monitoringBase) != "" {
		c.monitoringBase = strings.TrimRight(strings.TrimSpace(monitoringBase), "/")
	}
	c.mu.Unlock()
}

// ClearCache clears cached OAuth2 tokens, machine type specs, and monitoring egress summaries.
func (c *Client) ClearCache() {
	c.tokenMu.Lock()
	clear(c.tokenCache)
	c.tokenMu.Unlock()

	c.mtMu.Lock()
	clear(c.machineTypeCache)
	c.mtMu.Unlock()

	c.egressMu.Lock()
	clear(c.egressCache)
	c.egressMu.Unlock()
}

func (c *Client) getHTTPClient() *http.Client {
	c.mu.RLock()
	hc := c.httpClient
	c.mu.RUnlock()
	return hc
}

func (c *Client) getBaseURLs() (computeBase, monitoringBase string) {
	c.mu.RLock()
	computeBase = c.computeBase
	monitoringBase = c.monitoringBase
	c.mu.RUnlock()
	return computeBase, monitoringBase
}

type gcpErrorEnvelope struct {
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
		Errors  []struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"errors"`
	} `json:"error"`
}

func parseAPIError(statusCode int, body []byte) *APIError {
	apiErr := &APIError{
		HTTPStatus: statusCode,
	}

	var env gcpErrorEnvelope
	if err := json.Unmarshal(body, &env); err == nil && env.Error != nil {
		apiErr.Code = env.Error.Code
		apiErr.Status = env.Error.Status
		apiErr.Message = env.Error.Message
		if apiErr.Status == "" && len(env.Error.Errors) > 0 {
			apiErr.Status = env.Error.Errors[0].Reason
		}
		if apiErr.Message == "" && len(env.Error.Errors) > 0 {
			apiErr.Message = env.Error.Errors[0].Message
		}
	}

	if strings.TrimSpace(apiErr.Message) == "" {
		snippet := strings.TrimSpace(string(body))
		if len(snippet) > 512 {
			snippet = snippet[:512]
		}
		if snippet == "" {
			snippet = http.StatusText(statusCode)
		}
		apiErr.Message = snippet
	}
	return apiErr
}

func (c *Client) doJSON(ctx context.Context, key ServiceAccountKey, method, fullURL string, reqBody any, out any) error {
	token, err := c.getAccessToken(ctx, key)
	if err != nil {
		return err
	}

	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.getHTTPClient().Do(req)
	if err != nil {
		return fmt.Errorf("gcp request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return fmt.Errorf("read gcp response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(resp.StatusCode, respBytes)
	}

	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode gcp response: %w", err)
		}
	}
	return nil
}

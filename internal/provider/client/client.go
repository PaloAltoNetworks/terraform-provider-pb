// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package client is a tiny hand-written HTTP client for the Prisma Browser API.
// It exposes a single request primitive (Do); each resource builds its own typed
// API client on top of it.
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
)

// ErrNotFound is returned by Do when the API responds 404, so a resource's Read
// can drop the resource from state (errors.Is(err, client.ErrNotFound)).
var ErrNotFound = errors.New("not found")

// StatusError is what Do returns for a non-2xx response other than 404, with the same message as before.
type StatusError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s %s -> %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

// IsRejection reports whether err is the server rejecting the request itself: a 4xx other than 401, 403, 408 and 429.
func IsRejection(err error) bool {
	var se *StatusError
	if !errors.As(err, &se) {
		return false
	}
	switch se.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return se.StatusCode >= 400 && se.StatusCode < 500
}

// Header is one extra request header for Do.
type Header struct{ Key, Value string }

const (
	defaultMaxRetries             = 4
	defaultInitialBackoff         = 500 * time.Millisecond
	defaultMaxBackoff             = 10 * time.Second
	defaultMaxRetryAfter          = 135 * time.Second
	defaultRateLimitInitialWait   = 60 * time.Second
	defaultRateLimitProbeInterval = 15 * time.Second
	defaultRateLimitMaxRetries    = 6
)

type Client struct {
	BaseURL string // e.g. https://api.sase.paloaltonetworks.com/seb-api
	Token   string // bearer JWT
	HTTP    *http.Client
	// Retry and rate-limit settings; zero values fall back to the defaults above.
	MaxRetries             int
	InitialBackoff         time.Duration
	MaxBackoff             time.Duration
	MaxRetryAfter          time.Duration
	RateLimitInitialWait   time.Duration
	RateLimitProbeInterval time.Duration
	RateLimitMaxRetries    int
	rateLimit              rateLimiter
	sleep                  func(context.Context, time.Duration) error
	now                    func() time.Time
}

func New(baseURL, token string) *Client {
	return &Client{BaseURL: baseURL, Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

// FetchToken performs an OAuth2 client-credentials exchange and returns the
// access token. Deliberately simple and stateless: it mints one token (no
// caching, no refresh) — the provider calls it once at Configure time. The
// service-account credentials are sent as HTTP Basic auth; the tenant is passed
// as the scope "tsg_id:<id>". The parameters go in a form body (RFC 6749
// §4.4.2): the auth server rejects them in the query string.
func FetchToken(ctx context.Context, authURL, clientID, clientSecret, tsgID string) (string, error) {
	if _, err := url.Parse(authURL); err != nil {
		return "", fmt.Errorf("invalid auth_url %q: %w", authURL, err)
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	if tsgID != "" {
		form.Set("scope", "tsg_id:"+tsgID)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(clientID, clientSecret)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("auth request -> %d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("decoding auth response: %w", err)
	}
	if out.AccessToken == "" {
		return "", fmt.Errorf("auth response contained no access_token: %s", string(raw))
	}
	return out.AccessToken, nil
}

// Do performs a JSON HTTP request and returns the raw response body. It is the
// single transport every resource's typed API client is built on: it marshals the
// (optional) typed request body, sends it, and hands back the response bytes for
// the caller to decode into a typed response. A 404 is reported as ErrNotFound;
// any other non-2xx as a *StatusError carrying the response body.
//
// headers are extra request headers, for the preview operations that must be
// opted into with x-prisma-browser-preview.
func (c *Client) Do(ctx context.Context, method, path string, body any, headers ...Header) ([]byte, error) {
	var rawBody any
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rawBody = b
	}

	targetURL := c.BaseURL + withDraftVersion(method, path)
	req, err := retryablehttp.NewRequestWithContext(ctx, method, targetURL, rawBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, h := range headers {
		req.Header.Set(h.Key, h.Value)
	}

	maxTransientRetries := c.maxRetries()
	maxRateLimitRetries := c.rateLimitMaxRetries()
	var isProbe bool
	var transientAttempt, rateLimitAttempt int

	rc := c.newRetryClient(maxTransientRetries, maxRateLimitRetries, &isProbe, &transientAttempt, &rateLimitAttempt)
	resp, err := rc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusNotFound {
		return raw, ErrNotFound
	}
	if resp.StatusCode >= 400 {
		return raw, &StatusError{Method: method, Path: path, StatusCode: resp.StatusCode, Body: string(raw)}
	}
	return raw, nil
}

// rateLimitTransport wraps an http.RoundTripper so every attempt coordinates with Client.rateLimit.
type rateLimitTransport struct {
	client  *Client
	base    http.RoundTripper
	isProbe *bool
}

func (t *rateLimitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	probe, err := t.client.beforeRequest(req.Context())
	if err != nil {
		return nil, err
	}
	*t.isProbe = probe
	return t.base.RoundTrip(req)
}

func (c *Client) newRetryClient(maxTransientRetries, maxRateLimitRetries int, isProbe *bool, transientAttempt, rateLimitAttempt *int) *retryablehttp.Client {
	var httpClient http.Client
	if c.HTTP != nil {
		httpClient = *c.HTTP
	} else {
		httpClient.Timeout = 30 * time.Second
	}
	base := httpClient.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	httpClient.Transport = &rateLimitTransport{
		client:  c,
		base:    base,
		isProbe: isProbe,
	}

	return &retryablehttp.Client{
		HTTPClient:   &httpClient,
		Logger:       nil,
		RetryWaitMin: c.initialBackoff(),
		RetryWaitMax: c.maxBackoff(),
		RetryMax:     maxTransientRetries + maxRateLimitRetries,
		ErrorHandler: retryablehttp.PassthroughErrorHandler,
		CheckRetry: func(ctx context.Context, resp *http.Response, err error) (bool, error) {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return false, ctxErr
			}
			if err != nil {
				return false, err
			}
			if resp.StatusCode == http.StatusTooManyRequests {
				if maxRateLimitRetries > 0 {
					retryAfter, hasRetryAfter := c.parseRetryAfter(resp.Header.Get("Retry-After"))
					c.rateLimit.onRateLimited(c.nowTime(), *isProbe, c.rateLimitInitialWait(), c.rateLimitProbeInterval(), retryAfter, hasRetryAfter)
				}
				if *rateLimitAttempt < maxRateLimitRetries {
					*rateLimitAttempt++
					return true, nil
				}
				return false, nil
			}

			c.rateLimit.onResponse(c.nowTime(), resp.Header)

			if isTransientStatus(resp.StatusCode) && *transientAttempt < maxTransientRetries {
				*transientAttempt++
				return true, nil
			}
			return false, nil
		},
		Backoff: func(minWait, maxWait time.Duration, _ int, resp *http.Response) time.Duration {
			if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
				return 0
			}
			delay := c.transientBackoff(minWait, maxWait, *transientAttempt-1, resp)
			if c.sleep != nil {
				if delay > 0 {
					_ = c.sleep(context.Background(), delay)
				}
				return 0
			}
			return delay
		},
	}
}

func isTransientStatus(code int) bool {
	return code == http.StatusBadGateway || code == http.StatusServiceUnavailable
}

func (c *Client) maxRetries() int {
	if c.MaxRetries < 0 {
		return 0
	}
	if c.MaxRetries > 0 {
		return c.MaxRetries
	}
	return defaultMaxRetries
}

func (c *Client) rateLimitMaxRetries() int {
	if c.MaxRetries < 0 || c.RateLimitMaxRetries < 0 {
		return 0
	}
	if c.RateLimitMaxRetries > 0 {
		return c.RateLimitMaxRetries
	}
	return defaultRateLimitMaxRetries
}

func (c *Client) initialBackoff() time.Duration {
	if c.InitialBackoff > 0 {
		return c.InitialBackoff
	}
	return defaultInitialBackoff
}

func (c *Client) maxBackoff() time.Duration {
	if c.MaxBackoff > 0 {
		return c.MaxBackoff
	}
	return defaultMaxBackoff
}

func (c *Client) rateLimitInitialWait() time.Duration {
	if c.RateLimitInitialWait > 0 {
		return c.RateLimitInitialWait
	}
	return defaultRateLimitInitialWait
}

func (c *Client) rateLimitProbeInterval() time.Duration {
	if c.RateLimitProbeInterval > 0 {
		return c.RateLimitProbeInterval
	}
	return defaultRateLimitProbeInterval
}

func (c *Client) nowTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *Client) beforeRequest(ctx context.Context) (bool, error) {
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		isProbe, wait, unblocked := c.rateLimit.acquire(c.nowTime(), c.rateLimitProbeInterval())
		if wait <= 0 {
			return isProbe, nil
		}
		if err := c.waitFor(ctx, wait, unblocked); err != nil {
			return false, err
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if unblocked == nil && !c.rateLimit.isBlocked() {
			return false, nil
		}
	}
}

func (c *Client) transientBackoff(minWait, maxWait time.Duration, attempt int, resp *http.Response) time.Duration {
	if resp != nil {
		if d, ok := c.parseRetryAfter(resp.Header.Get("Retry-After")); ok {
			return d
		}
	}
	// Delegate exponential backoff to go-retryablehttp with nil resp so invalid or uncapped Retry-After headers are not re-parsed.
	return retryablehttp.DefaultBackoff(minWait, maxWait, attempt, nil)
}

func (c *Client) parseRetryAfter(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	capWait := c.MaxRetryAfter
	if capWait <= 0 {
		capWait = defaultMaxRetryAfter
	}
	if secs, err := strconv.Atoi(value); err == nil {
		if secs <= 0 {
			return 0, true
		}
		d := time.Duration(secs) * time.Second
		if d > capWait {
			return capWait, true
		}
		return d, true
	}
	if t, err := http.ParseTime(value); err == nil {
		d := t.Sub(c.nowTime())
		if d <= 0 {
			return 0, true
		}
		if d > capWait {
			return capWait, true
		}
		return d, true
	}
	return 0, false
}

func (c *Client) waitFor(ctx context.Context, d time.Duration, unblocked <-chan struct{}) error {
	if d <= 0 {
		return ctx.Err()
	}
	if c.sleep != nil {
		return c.sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-unblocked:
		return nil
	case <-timer.C:
		return nil
	}
}

// Writes land in the tenant's draft configuration version, and the active
// version does not see them until the draft is published — a freshly created
// entity 404s under configurationVersion=active. Reads must therefore be
// draft-scoped, or the provider writes an entity and immediately fails to read
// it back.
//
// The parameter is only accepted by endpoints serving versioned configuration.
// Devices, users, user-requests and the integrations are runtime or identity
// data with no versions, and reject it outright:
//
//	GET /v1/users?groupId=...&configurationVersion=draft
//	-> 400 unsupported query parameter(s): configurationVersion
//
// so those paths are left alone.
const draftVersionParam = "configurationVersion=draft"

// unversionedPrefixes are the paths that do not accept configurationVersion.
// Listed as prefixes because each covers both the collection and the item.
var unversionedPrefixes = []string{
	"/v1/users",
	"/v1/devices",
	"/v1/user-requests",
	"/v1/integrations/",
	"/v1/configuration-management/",
	"/v1/applications/categories",
	"/v1/applications/plugins",
}

// withDraftVersion adds configurationVersion=draft to a GET on a versioned
// endpoint. Only GET: writes target the draft implicitly, and the parameter is
// not a write-side input.
func withDraftVersion(method, path string) string {
	if method != http.MethodGet {
		return path
	}
	for _, prefix := range unversionedPrefixes {
		if strings.HasPrefix(path, prefix) {
			return path
		}
	}
	if strings.Contains(path, "configurationVersion=") {
		return path // caller was explicit; leave it
	}
	if strings.Contains(path, "?") {
		return path + "&" + draftVersionParam
	}
	return path + "?" + draftVersionParam
}

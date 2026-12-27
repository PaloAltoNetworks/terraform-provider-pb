// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package client is a tiny hand-written HTTP client for the Prisma Browser API.
// It exposes a single request primitive (Do); each resource builds its own typed
// API client on top of it.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/hashicorp/terraform-plugin-log/tflog"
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
	defaultMaxRetryAfter          = 330 * time.Second
	defaultRateLimitInitialWait   = 60 * time.Second
	defaultRateLimitProbeInterval = 30 * time.Second
	defaultRateLimitMaxRetries    = 10
)

type Client struct {
	BaseURL string // e.g. https://api.sase.paloaltonetworks.com/seb-api
	Token   string // bearer JWT
	Version string // provider version, sent in the User-Agent
	HTTP    *http.Client
	// Retry and rate-limit settings; zero values fall back to the defaults above.
	maxRetries             int
	initialBackoff         time.Duration
	maxBackoff             time.Duration
	maxRetryAfter          time.Duration
	rateLimitInitialWait   time.Duration
	rateLimitProbeInterval time.Duration
	rateLimitMaxRetries    int
	rateLimit              rateLimiter
	sleep                  func(context.Context, time.Duration) error
	now                    func() time.Time
}

func New(baseURL, token, version string) *Client {
	return &Client{BaseURL: baseURL, Token: token, Version: version, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

// WithFastRetriesForTest shortens retry and rate-limit waits to nanoseconds for unit tests against fake servers.
func (c *Client) WithFastRetriesForTest() *Client {
	c.initialBackoff = time.Nanosecond
	c.maxBackoff = time.Nanosecond
	c.rateLimitInitialWait = time.Nanosecond
	c.rateLimitProbeInterval = time.Nanosecond
	return c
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
	req, err := c.newRequest(ctx, method, path, body, headers...)
	if err != nil {
		return nil, err
	}

	attempt := &retryAttempt{
		client:              c,
		ctx:                 ctx,
		maxTransientRetries: c.effectiveMaxRetries(),
		maxRateLimitRetries: c.effectiveRateLimitMaxRetries(),
	}
	resp, err := attempt.do(req)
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

func (c *Client) userAgent() string {
	if os.Getenv("TF_ACC") != "" {
		return "terraform-provider-pb/acc"
	}
	if c.Version == "" {
		return "terraform-provider-pb/dev"
	}
	return "terraform-provider-pb/" + c.Version
}

func (c *Client) newRequest(ctx context.Context, method, path string, body any, headers ...Header) (*retryablehttp.Request, error) {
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
	req.Header.Set("User-Agent", c.userAgent())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, h := range headers {
		req.Header.Set(h.Key, h.Value)
	}
	return req, nil
}

// retryAttempt tracks per-call retry counters and coordinates pre-attempt rate limiting outside http.Client.Timeout.
type retryAttempt struct {
	client              *Client
	ctx                 context.Context
	maxTransientRetries int
	maxRateLimitRetries int
	transientAttempt    int
	rateLimitAttempt    int
	isProbe             bool
}

func (a *retryAttempt) do(req *retryablehttp.Request) (*http.Response, error) {
	if err := a.prepare(req.Request); err != nil {
		return nil, err
	}
	return a.retryClient().Do(req)
}

func (a *retryAttempt) retryClient() *retryablehttp.Client {
	return &retryablehttp.Client{
		HTTPClient:   a.client.httpClient(),
		Logger:       nil,
		RetryWaitMin: durationOrDefault(a.client.initialBackoff, defaultInitialBackoff),
		RetryWaitMax: durationOrDefault(a.client.maxBackoff, defaultMaxBackoff),
		RetryMax:     a.maxTransientRetries + a.maxRateLimitRetries,
		ErrorHandler: retryablehttp.PassthroughErrorHandler,
		PrepareRetry: a.prepare,
		CheckRetry:   a.checkRetry,
		Backoff:      a.backoff,
	}
}

func (a *retryAttempt) prepare(req *http.Request) error {
	probe, err := a.client.beforeRequest(req.Context())
	if err != nil {
		return err
	}
	a.isProbe = probe
	return nil
}

func (a *retryAttempt) checkRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	if err != nil {
		return false, err
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return a.handleRateLimit(resp), nil
	}
	if isTransientStatus(resp.StatusCode) || isRetryableConflict(resp) {
		if a.transientAttempt < a.maxTransientRetries {
			a.transientAttempt++
			return true, nil
		}
		return false, nil
	}
	a.client.rateLimit.onResponse(a.client.nowTime(), a.isProbe, resp.Header)
	return false, nil
}

func (a *retryAttempt) handleRateLimit(resp *http.Response) bool {
	if a.maxRateLimitRetries > 0 {
		retryAfter, hasRetryAfter := a.client.parseRetryAfter(resp.Header.Get("Retry-After"))
		initialWait := durationOrDefault(a.client.rateLimitInitialWait, defaultRateLimitInitialWait)
		probeInterval := durationOrDefault(a.client.rateLimitProbeInterval, defaultRateLimitProbeInterval)
		if entered, wait := a.client.rateLimit.onRateLimited(a.client.nowTime(), a.isProbe, initialWait, probeInterval, retryAfter, hasRetryAfter); entered {
			tflog.Warn(a.ctx, "API rate limit reached (HTTP 429); pausing requests for cooldown", map[string]any{
				"wait":           wait.String(),
				"probe_interval": probeInterval.String(),
			})
		}
	}
	if a.rateLimitAttempt < a.maxRateLimitRetries {
		a.rateLimitAttempt++
		return true
	}
	return false
}

func (a *retryAttempt) backoff(minWait, maxWait time.Duration, _ int, resp *http.Response) time.Duration {
	if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
		return 0
	}
	delay := a.client.transientBackoff(minWait, maxWait, a.transientAttempt-1, resp)
	if a.client.sleep != nil {
		if delay > 0 {
			_ = a.client.sleep(a.ctx, delay)
		}
		return 0
	}
	return delay
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func isTransientStatus(code int) bool {
	return code == http.StatusBadGateway || code == http.StatusServiceUnavailable
}

// isRetryableConflict reports a 409 whose body asks the caller to retry, such as the policy write lock. Other 409s
// (duplicate name, empty draft) are permanent and must not be retried. The body is restored for the caller.
func isRetryableConflict(resp *http.Response) bool {
	if resp.StatusCode != http.StatusConflict || resp.Body == nil {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return err == nil && bytes.Contains(bytes.ToLower(body), []byte("please retry"))
}

func durationOrDefault(v, fallback time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return fallback
}

func (c *Client) effectiveMaxRetries() int {
	if c.maxRetries < 0 {
		return 0
	}
	if c.maxRetries > 0 {
		return c.maxRetries
	}
	return defaultMaxRetries
}

func (c *Client) effectiveRateLimitMaxRetries() int {
	if c.maxRetries < 0 || c.rateLimitMaxRetries < 0 {
		return 0
	}
	if c.rateLimitMaxRetries > 0 {
		return c.rateLimitMaxRetries
	}
	return defaultRateLimitMaxRetries
}

func (c *Client) nowTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *Client) beforeRequest(ctx context.Context) (bool, error) {
	probeInterval := durationOrDefault(c.rateLimitProbeInterval, defaultRateLimitProbeInterval)
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		isProbe, wait, unblocked := c.rateLimit.acquire(c.nowTime(), probeInterval)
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
	capWait := durationOrDefault(c.maxRetryAfter, defaultMaxRetryAfter)
	if secs, err := strconv.ParseInt(value, 10, 64); err == nil {
		return clampRetryAfterSeconds(secs, capWait), true
	}
	if t, err := http.ParseTime(value); err == nil {
		return clampDuration(t.Sub(c.nowTime()), capWait), true
	}
	return 0, false
}

func clampRetryAfterSeconds(secs int64, capWait time.Duration) time.Duration {
	if secs <= 0 {
		return 0
	}
	if secs > math.MaxInt64/int64(time.Second) {
		return capWait
	}
	return clampDuration(time.Duration(secs)*time.Second, capWait)
}

func clampDuration(d, capWait time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	if d > capWait {
		return capWait
	}
	return d
}

func (c *Client) waitFor(ctx context.Context, d time.Duration, unblocked <-chan struct{}) error {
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

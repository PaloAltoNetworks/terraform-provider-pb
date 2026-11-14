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
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrNotFound is returned by Do when the API responds 404, so a resource's Read
// can drop the resource from state (errors.Is(err, client.ErrNotFound)).
var ErrNotFound = errors.New("not found")

// Header is one extra request header for Do.
type Header struct{ Key, Value string }

type Client struct {
	BaseURL string // e.g. https://api.sase.paloaltonetworks.com/seb-api
	Token   string // bearer JWT
	HTTP    *http.Client
	// RetryDelay is the wait before the first retry of a gateway error, doubled for each one after.
	RetryDelay time.Duration
}

func New(baseURL, token string) *Client {
	return &Client{BaseURL: baseURL, Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}, RetryDelay: DefaultRetryDelay}
}

// FetchToken performs an OAuth2 client-credentials exchange and returns the
// access token. Deliberately simple and stateless: it mints one token (no
// caching, no refresh) — the provider calls it once at Configure time. The
// service-account credentials are sent as HTTP Basic auth; the tenant is passed
// as the scope "tsg_id:<id>".
func FetchToken(ctx context.Context, authURL, clientID, clientSecret, tsgID string) (string, error) {
	u, err := url.Parse(authURL)
	if err != nil {
		return "", fmt.Errorf("invalid auth_url %q: %w", authURL, err)
	}
	q := u.Query()
	q.Set("grant_type", "client_credentials")
	if tsgID != "" {
		q.Set("scope", "tsg_id:"+tsgID)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), nil)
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
// any other non-2xx as an error carrying the response body.
//
// A gateway error (502, 503, 504) is retried, but only for a request that changes nothing: a GET, or
// a dry run. The API sits behind a gateway that drops a connection now and then, and a plan or an
// apply should not fail on it. A write is never retried, since the gateway may have passed it on.
//
// headers are extra request headers, for the preview operations that must be
// opted into with x-prisma-browser-preview.
func (c *Client) Do(ctx context.Context, method, path string, body any, headers ...Header) ([]byte, error) {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		payload = b
	}

	delay := c.RetryDelay
	for attempt := 1; ; attempt++ {
		raw, status, err := c.send(ctx, method, path, payload, headers)
		if err != nil {
			return nil, err
		}
		if attempt < maxAttempts && isTransient(status) && changesNothing(method, path) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
			delay *= 2
			continue
		}
		if status == http.StatusNotFound {
			return raw, ErrNotFound
		}
		if status >= 400 {
			return raw, newAPIError(method, path, status, raw)
		}
		return raw, nil
	}
}

// maxAttempts is how many times a request that changes nothing is sent before a gateway error is
// reported.
const maxAttempts = 3

// DefaultRetryDelay is the wait before the first retry. It doubles for each one after.
const DefaultRetryDelay = 300 * time.Millisecond

func isTransient(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

func changesNothing(method, path string) bool {
	return method == http.MethodGet || strings.Contains(path, "dryRun=true")
}

func (c *Client) send(ctx context.Context, method, path string, payload []byte, headers []Header) ([]byte, int, error) {
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+withDraftVersion(method, path), reader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, h := range headers {
		req.Header.Set(h.Key, h.Value)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return raw, resp.StatusCode, nil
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

// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestDoReturnsAStatusError(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "dataIn.active must be true", http.StatusBadRequest)
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	_, err := c.Do(context.Background(), http.MethodPost, "/v1/things", map[string]string{})

	var se *StatusError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v (%T), want a *StatusError", err, err)
	}
	if se.StatusCode != http.StatusBadRequest {
		t.Errorf("StatusCode = %d, want 400", se.StatusCode)
	}
	want := "POST /v1/things -> 400: dataIn.active must be true\n"
	if err.Error() != want {
		t.Errorf("message = %q, want %q (the text callers and tests already match on)", err.Error(), want)
	}
}

func TestIsRejection(t *testing.T) {
	t.Parallel()

	status := func(code int) error { return &StatusError{Method: "POST", Path: "/p", StatusCode: code} }

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"validation", status(http.StatusBadRequest), true},
		{"unprocessable", status(http.StatusUnprocessableEntity), true},
		{"conflict", status(http.StatusConflict), true},
		{"wrapped rejection", fmt.Errorf("dry run: %w", status(http.StatusBadRequest)), true},

		// Not a verdict on the request.
		{"unauthorized", status(http.StatusUnauthorized), false},
		{"forbidden", status(http.StatusForbidden), false},
		{"request timeout", status(http.StatusRequestTimeout), false},
		{"throttled", status(http.StatusTooManyRequests), false},
		{"server error", status(http.StatusInternalServerError), false},
		{"bad gateway", status(http.StatusBadGateway), false},
		{"transport error", errors.New("dial tcp: connection refused"), false},
		{"not found", ErrNotFound, false},
		{"nil", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsRejection(tc.err); got != tc.want {
				t.Errorf("IsRejection(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// The auth server reads grant_type and scope from the form body only.
func TestFetchTokenSendsAFormBody(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			t.Errorf("query string = %q, want none", r.URL.RawQuery)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatalf("parsing form: %v", err)
		}
		if got := r.PostForm.Get("grant_type"); got != "client_credentials" {
			t.Errorf("grant_type = %q", got)
		}
		if got := r.PostForm.Get("scope"); got != "tsg_id:123" {
			t.Errorf("scope = %q", got)
		}
		if id, secret, _ := r.BasicAuth(); id != "id" || secret != "secret" {
			t.Errorf("basic auth = %q:%q", id, secret)
		}
		fmt.Fprint(w, `{"access_token": "token"}`)
	}))
	defer srv.Close()

	token, err := FetchToken(context.Background(), srv.URL, "id", "secret", "123")
	if err != nil {
		t.Fatalf("FetchToken: %v", err)
	}
	if token != "token" {
		t.Errorf("token = %q", token)
	}
}

func TestDoRetries429AndPreservesBodyAndHeaders(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	var seenBodies []string
	var seenPreview []string
	var seenAuth []string
	var seenContentType []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading body on attempt %d: %v", n, err)
		}
		seenBodies = append(seenBodies, string(b))
		seenPreview = append(seenPreview, r.Header.Get("x-prisma-browser-preview"))
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		seenContentType = append(seenContentType, r.Header.Get("Content-Type"))

		if n == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"RATE_LIMIT_EXCEEDED"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"123"}`))
	}))
	defer srv.Close()

	var sleeps []time.Duration
	c := &Client{
		BaseURL: srv.URL,
		Token:   "secret-jwt",
		HTTP:    srv.Client(),
		sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		},
		jitter: func(d time.Duration) time.Duration { return d },
	}

	raw, err := c.Do(
		context.Background(),
		http.MethodPost,
		"/v1/things",
		map[string]string{"name": "rule-1"},
		Header{Key: "x-prisma-browser-preview", Value: "true"},
	)
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if string(raw) != `{"id":"123"}` {
		t.Errorf("body = %q, want %q", string(raw), `{"id":"123"}`)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
	for i := range 2 {
		if seenBodies[i] != `{"name":"rule-1"}` {
			t.Errorf("attempt %d body = %q, want %q", i+1, seenBodies[i], `{"name":"rule-1"}`)
		}
		if seenPreview[i] != "true" {
			t.Errorf("attempt %d preview header = %q, want true", i+1, seenPreview[i])
		}
		if seenAuth[i] != "Bearer secret-jwt" {
			t.Errorf("attempt %d auth header = %q, want Bearer secret-jwt", i+1, seenAuth[i])
		}
		if seenContentType[i] != "application/json" {
			t.Errorf("attempt %d content-type = %q, want application/json", i+1, seenContentType[i])
		}
	}
	if len(sleeps) != 1 || sleeps[0] != defaultInitialBackoff {
		t.Errorf("sleeps = %v, want [%v]", sleeps, defaultInitialBackoff)
	}
}

func TestDoRetries502Then503ThenSucceedsWithExponentialBackoff(t *testing.T) {
	t.Parallel()

	statuses := []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusOK}
	var attempts atomic.Int32
	var seenBodies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := int(attempts.Add(1)) - 1
		b, _ := io.ReadAll(r.Body)
		seenBodies = append(seenBodies, string(b))
		w.WriteHeader(statuses[idx])
		if statuses[idx] == http.StatusOK {
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		_, _ = w.Write([]byte("transient"))
	}))
	defer srv.Close()

	var sleeps []time.Duration
	c := &Client{
		BaseURL: srv.URL,
		Token:   "tok",
		HTTP:    srv.Client(),
		sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		},
		jitter: func(d time.Duration) time.Duration { return d },
	}

	raw, err := c.Do(context.Background(), http.MethodPut, "/v1/things/1", map[string]int{"v": 42})
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if string(raw) != `{"ok":true}` {
		t.Errorf("body = %q, want %q", string(raw), `{"ok":true}`)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
	for i, body := range seenBodies {
		if body != `{"v":42}` {
			t.Errorf("attempt %d body = %q, want %q", i+1, body, `{"v":42}`)
		}
	}
	wantSleeps := []time.Duration{defaultInitialBackoff, 2 * defaultInitialBackoff}
	if len(sleeps) != len(wantSleeps) || sleeps[0] != wantSleeps[0] || sleeps[1] != wantSleeps[1] {
		t.Errorf("sleeps = %v, want %v", sleeps, wantSleeps)
	}
}

func TestDoRespectsRetryAfterDeltaSecondsAndCaps(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		header   string
		wantWait time.Duration
		maxWait  time.Duration
		status   int
	}{
		{"small delta", "3", 3 * time.Second, 0, http.StatusTooManyRequests},
		{"zero delta", "0", 0, 0, http.StatusTooManyRequests},
		{"negative delta", "-5", 0, 0, http.StatusServiceUnavailable},
		{"capped delta", "3600", defaultMaxRetryAfter, 0, http.StatusTooManyRequests},
		{"custom cap", "60", 12 * time.Second, 12 * time.Second, http.StatusServiceUnavailable},
		{"invalid falls back to backoff", "not-a-date", defaultInitialBackoff, 0, http.StatusTooManyRequests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if attempts.Add(1) == 1 {
					w.Header().Set("Retry-After", tc.header)
					w.WriteHeader(tc.status)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{}`))
			}))
			defer srv.Close()

			var sleeps []time.Duration
			c := &Client{
				BaseURL:       srv.URL,
				HTTP:          srv.Client(),
				MaxRetryAfter: tc.maxWait,
				sleep: func(_ context.Context, d time.Duration) error {
					sleeps = append(sleeps, d)
					return nil
				},
				jitter: func(d time.Duration) time.Duration { return d },
			}

			if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
				t.Fatalf("Do returned error: %v", err)
			}
			if len(sleeps) != 1 || sleeps[0] != tc.wantWait {
				t.Errorf("sleeps = %v, want [%v]", sleeps, tc.wantWait)
			}
		})
	}
}

func TestDoRespectsRetryAfterHTTPDate(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name     string
		retryAt  time.Time
		wantWait time.Duration
	}{
		{"future date", fixedNow.Add(7 * time.Second), 7 * time.Second},
		{"far future capped", fixedNow.Add(10 * time.Minute), defaultMaxRetryAfter},
		{"past date", fixedNow.Add(-5 * time.Second), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if attempts.Add(1) == 1 {
					w.Header().Set("Retry-After", tc.retryAt.Format(http.TimeFormat))
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			var sleeps []time.Duration
			c := &Client{
				BaseURL: srv.URL,
				HTTP:    srv.Client(),
				now:     func() time.Time { return fixedNow },
				sleep: func(_ context.Context, d time.Duration) error {
					sleeps = append(sleeps, d)
					return nil
				},
			}

			if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
				t.Fatalf("Do returned error: %v", err)
			}
			if len(sleeps) != 1 || sleeps[0] != tc.wantWait {
				t.Errorf("sleeps = %v, want [%v]", sleeps, tc.wantWait)
			}
		})
	}
}

func TestDoExhaustsMaxRetriesAndReturnsFinalStatusError(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprintf(w, "throttled attempt %d", n)
	}))
	defer srv.Close()

	var sleeps []time.Duration
	c := &Client{
		BaseURL: srv.URL,
		HTTP:    srv.Client(),
		sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		},
		jitter: func(d time.Duration) time.Duration { return d },
	}

	raw, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil)
	if got := attempts.Load(); got != defaultMaxRetries+1 {
		t.Fatalf("attempts = %d, want %d", got, defaultMaxRetries+1)
	}
	if len(sleeps) != defaultMaxRetries {
		t.Fatalf("sleep count = %d, want %d", len(sleeps), defaultMaxRetries)
	}
	var se *StatusError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v (%T), want *StatusError", err, err)
	}
	if se.StatusCode != http.StatusTooManyRequests {
		t.Errorf("StatusCode = %d, want 429", se.StatusCode)
	}
	wantBody := fmt.Sprintf("throttled attempt %d", defaultMaxRetries+1)
	if se.Body != wantBody {
		t.Errorf("Body = %q, want %q", se.Body, wantBody)
	}
	if string(raw) != wantBody {
		t.Errorf("raw = %q, want %q", string(raw), wantBody)
	}
}

func TestDoDoesNotRetryNonRetryableStatuses(t *testing.T) {
	t.Parallel()

	for _, status := range []int{
		http.StatusBadRequest,
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusNotFound,
		http.StatusConflict,
		http.StatusUnprocessableEntity,
		http.StatusInternalServerError,
		http.StatusNotImplemented,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()

			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				attempts.Add(1)
				w.WriteHeader(status)
				_, _ = w.Write([]byte("nope"))
			}))
			defer srv.Close()

			c := &Client{
				BaseURL: srv.URL,
				HTTP:    srv.Client(),
				sleep: func(_ context.Context, _ time.Duration) error {
					t.Error("sleep must not be called for non-retryable status")
					return nil
				},
			}

			_, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil)
			if err == nil {
				t.Fatalf("status %d: expected error, got nil", status)
			}
			if got := attempts.Load(); got != 1 {
				t.Errorf("status %d: attempts = %d, want 1", status, got)
			}
			if status == http.StatusNotFound && !errors.Is(err, ErrNotFound) {
				t.Errorf("404: err = %v, want ErrNotFound", err)
			}
		})
	}
}

func TestDoRespectsContextCancellationDuringBackoff(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()

	c := &Client{
		BaseURL:        srv.URL,
		HTTP:           srv.Client(),
		InitialBackoff: 5 * time.Second,
		MaxBackoff:     10 * time.Second,
	}

	start := time.Now()
	_, err := c.Do(ctx, http.MethodGet, "/v1/things", nil)
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed > time.Second {
		t.Errorf("cancellation took %v, expected prompt exit", elapsed)
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1", got)
	}
}

func TestRetryBackoffCapAndJitterRange(t *testing.T) {
	t.Parallel()

	c := &Client{
		InitialBackoff: 500 * time.Millisecond,
		MaxBackoff:     2 * time.Second,
	}

	for attempt := range 6 {
		d := c.retryDelay(attempt, "")
		expectedCap := c.InitialBackoff << attempt
		if expectedCap > c.MaxBackoff {
			expectedCap = c.MaxBackoff
		}
		if d < expectedCap/2 || d >= expectedCap {
			t.Errorf("attempt %d: delay = %v, want in [%v, %v)", attempt, d, expectedCap/2, expectedCap)
		}
	}
}

func TestMaxRetriesConfiguration(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	c := &Client{
		BaseURL:    srv.URL,
		HTTP:       srv.Client(),
		MaxRetries: -1,
	}
	_, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("attempts with MaxRetries=-1 = %d, want 1", got)
	}

	attempts.Store(0)
	c2 := &Client{
		BaseURL:        srv.URL,
		HTTP:           srv.Client(),
		MaxRetries:     2,
		InitialBackoff: time.Nanosecond,
		MaxBackoff:     time.Nanosecond,
	}
	_, err = c2.Do(context.Background(), http.MethodGet, "/v1/things", nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if got := attempts.Load(); got != 3 {
		t.Errorf("attempts with MaxRetries=2 = %d, want 3", got)
	}
}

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
	"sync"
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

func newFakeClock(start time.Time) (now func() time.Time, sleep func(context.Context, time.Duration) error, sleeps func() []time.Duration) {
	var mu sync.Mutex
	cur := start
	var recorded []time.Duration

	now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	sleep = func(ctx context.Context, d time.Duration) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		mu.Lock()
		recorded = append(recorded, d)
		cur = cur.Add(d)
		mu.Unlock()
		return nil
	}
	sleeps = func() []time.Duration {
		mu.Lock()
		defer mu.Unlock()
		out := make([]time.Duration, len(recorded))
		copy(out, recorded)
		return out
	}
	return now, sleep, sleeps
}

type failingRoundTripper struct {
	calls atomic.Int32
	err   error
}

func (f *failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	f.calls.Add(1)
	return nil, f.err
}

func TestDoRetries429AndPreservesBodyAndHeaders(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	var seenBodies, seenPreview, seenAuth, seenContentType []string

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
			_, _ = w.Write([]byte(`{"_error":"RATE_LIMIT_EXCEEDED"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"123"}`))
	}))
	defer srv.Close()

	now, sleep, sleeps := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
	c := &Client{BaseURL: srv.URL, Token: "secret-jwt", HTTP: srv.Client(), now: now, sleep: sleep}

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
	gotSleeps := sleeps()
	if len(gotSleeps) != 1 || gotSleeps[0] != defaultRateLimitInitialWait {
		t.Errorf("sleeps = %v, want [%v]", gotSleeps, defaultRateLimitInitialWait)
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
		name       string
		header     string
		wantSleeps []time.Duration
		maxWait    time.Duration
		status     int
	}{
		{"429 small delta", "3", []time.Duration{3 * time.Second}, 0, http.StatusTooManyRequests},
		{"429 zero delta", "0", nil, 0, http.StatusTooManyRequests},
		{"503 negative delta", "-5", nil, 0, http.StatusServiceUnavailable},
		{"429 capped delta", "3600", []time.Duration{defaultMaxRetryAfter}, 0, http.StatusTooManyRequests},
		{"429 int64 max overflow capped", "9223372036854775807", []time.Duration{defaultMaxRetryAfter}, 0, http.StatusTooManyRequests},
		{"503 custom cap", "60", []time.Duration{12 * time.Second}, 12 * time.Second, http.StatusServiceUnavailable},
		{"429 float Retry-After ignored falls back to initial wait", "1.0", []time.Duration{defaultRateLimitInitialWait}, 0, http.StatusTooManyRequests},
		{"429 invalid falls back to initial wait", "not-a-date", []time.Duration{defaultRateLimitInitialWait}, 0, http.StatusTooManyRequests},
		{"503 invalid falls back to backoff", "not-a-date", []time.Duration{defaultInitialBackoff}, 0, http.StatusServiceUnavailable},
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

			now, sleep, sleeps := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
			c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), maxRetryAfter: tc.maxWait, now: now, sleep: sleep}

			if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
				t.Fatalf("Do returned error: %v", err)
			}
			gotSleeps := sleeps()
			if len(gotSleeps) != len(tc.wantSleeps) {
				t.Fatalf("sleeps = %v, want %v", gotSleeps, tc.wantSleeps)
			}
			for i := range tc.wantSleeps {
				if gotSleeps[i] != tc.wantSleeps[i] {
					t.Errorf("sleep[%d] = %v, want %v", i, gotSleeps[i], tc.wantSleeps[i])
				}
			}
		})
	}
}

func TestParseRetryAfterInt64OverflowReturnsCap(t *testing.T) {
	t.Parallel()

	c := &Client{maxRetryAfter: 135 * time.Second}
	got, ok := c.parseRetryAfter("9223372036854775807")
	if !ok || got != 135*time.Second {
		t.Fatalf("parseRetryAfter(int64 max) = (%v, %v), want (135s, true)", got, ok)
	}
}

func TestDoRespectsRetryAfterHTTPDate(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name       string
		status     int
		retryAt    time.Time
		wantSleeps []time.Duration
	}{
		{"503 future date", http.StatusServiceUnavailable, fixedNow.Add(7 * time.Second), []time.Duration{7 * time.Second}},
		{"429 future date", http.StatusTooManyRequests, fixedNow.Add(25 * time.Second), []time.Duration{25 * time.Second}},
		{"429 far future capped", http.StatusTooManyRequests, fixedNow.Add(10 * time.Minute), []time.Duration{defaultMaxRetryAfter}},
		{"503 past date", http.StatusServiceUnavailable, fixedNow.Add(-5 * time.Second), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if attempts.Add(1) == 1 {
					w.Header().Set("Retry-After", tc.retryAt.Format(http.TimeFormat))
					w.WriteHeader(tc.status)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			now, sleep, sleeps := newFakeClock(fixedNow)
			c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), now: now, sleep: sleep}

			if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
				t.Fatalf("Do returned error: %v", err)
			}
			gotSleeps := sleeps()
			if len(gotSleeps) != len(tc.wantSleeps) {
				t.Fatalf("sleeps = %v, want %v", gotSleeps, tc.wantSleeps)
			}
			for i := range tc.wantSleeps {
				if gotSleeps[i] != tc.wantSleeps[i] {
					t.Errorf("sleep[%d] = %v, want %v", i, gotSleeps[i], tc.wantSleeps[i])
				}
			}
		})
	}
}

func TestDoExhaustsTransientMaxRetriesAndReturnsFinalStatusError(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "unavailable attempt %d", n)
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
	if se.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("StatusCode = %d, want 503", se.StatusCode)
	}
	wantBody := fmt.Sprintf("unavailable attempt %d", defaultMaxRetries+1)
	if se.Body != wantBody || string(raw) != wantBody {
		t.Errorf("body = (%q, %q), want %q", se.Body, string(raw), wantBody)
	}
}

const policyLockConflictBody = `{"error":{"code":"CONFLICT","message":"Another request is changing rules or sections in this policy at the same time, please retry"}}`

func TestDoRetriesPolicyLockConflictThenSucceeds(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	var seenBodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seenBodies = append(seenBodies, string(b))
		if attempts.Add(1) <= 2 {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(policyLockConflictBody))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "tok").WithFastRetriesForTest()
	raw, err := c.Do(context.Background(), http.MethodPost, "/v1/policy/sign-in/rules", map[string]int{"v": 1})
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
		if body != `{"v":1}` {
			t.Errorf("attempt %d body = %q, want %q", i+1, body, `{"v":1}`)
		}
	}
}

func TestDoPolicyLockConflictExhaustsRetriesAndKeepsBody(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(policyLockConflictBody))
	}))
	defer srv.Close()

	c := New(srv.URL, "tok").WithFastRetriesForTest()
	_, err := c.Do(context.Background(), http.MethodPost, "/v1/policy/sign-in/rules", nil)
	var se *StatusError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v, want *StatusError", err)
	}
	if se.StatusCode != http.StatusConflict || se.Body != policyLockConflictBody {
		t.Errorf("StatusError = %d %q, want 409 with the original body", se.StatusCode, se.Body)
	}
	if got := attempts.Load(); got != int32(defaultMaxRetries)+1 {
		t.Errorf("attempts = %d, want %d", got, defaultMaxRetries+1)
	}
}

func TestDoDoesNotRetryPermanentConflict(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":{"code":"CONFLICT","message":"group name already exists"}}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "tok").WithFastRetriesForTest()
	if _, err := c.Do(context.Background(), http.MethodPost, "/v1/device-groups", nil); err == nil {
		t.Fatal("expected error, got nil")
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1", got)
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

func TestDoDoesNotRetryTransportError(t *testing.T) {
	t.Parallel()

	transportErr := errors.New("dial tcp: connection refused")
	rt := &failingRoundTripper{err: transportErr}
	c := &Client{
		BaseURL: "http://127.0.0.1:1",
		HTTP:    &http.Client{Transport: rt},
	}

	_, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil)
	if !errors.Is(err, transportErr) {
		t.Fatalf("err = %v, want wrapping %v", err, transportErr)
	}
	if got := rt.calls.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1", got)
	}
}

func TestDoRespectsContextCancellationDuringBackoff(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		status int
	}{
		{"during 429 cooldown", http.StatusTooManyRequests},
		{"during 503 backoff", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				attempts.Add(1)
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			ctx, cancel := context.WithCancel(context.Background())
			go func() {
				time.Sleep(25 * time.Millisecond)
				cancel()
			}()

			c := &Client{
				BaseURL:              srv.URL,
				HTTP:                 srv.Client(),
				initialBackoff:       5 * time.Second,
				maxBackoff:           10 * time.Second,
				rateLimitInitialWait: 5 * time.Second,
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
		})
	}
}

func TestRetryBackoffCap(t *testing.T) {
	t.Parallel()

	c := &Client{
		initialBackoff: 500 * time.Millisecond,
		maxBackoff:     2 * time.Second,
	}

	want := []time.Duration{
		500 * time.Millisecond,
		1 * time.Second,
		2 * time.Second,
		2 * time.Second,
		2 * time.Second,
		2 * time.Second,
	}
	minWait := durationOrDefault(c.initialBackoff, defaultInitialBackoff)
	maxWait := durationOrDefault(c.maxBackoff, defaultMaxBackoff)
	for attempt, w := range want {
		d := c.transientBackoff(minWait, maxWait, attempt, nil)
		if d != w {
			t.Errorf("attempt %d: delay = %v, want %v", attempt, d, w)
		}
	}
}

func TestMaxRetriesConfiguration(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		if r.URL.Path == "/v1/rate-limited" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if r.URL.Path == "/v1/ok" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), maxRetries: -1}
	if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err == nil {
		t.Fatal("expected error for 502 with maxRetries=-1, got nil")
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("502 attempts with maxRetries=-1 = %d, want 1", got)
	}

	attempts.Store(0)
	if _, err := c.Do(context.Background(), http.MethodGet, "/v1/rate-limited", nil); err == nil {
		t.Fatal("expected error for 429 with maxRetries=-1, got nil")
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("429 attempts with maxRetries=-1 = %d, want 1", got)
	}

	attempts.Store(0)
	cNoRateRetry := &Client{BaseURL: srv.URL, HTTP: srv.Client(), rateLimitMaxRetries: -1}
	if _, err := cNoRateRetry.Do(context.Background(), http.MethodGet, "/v1/rate-limited", nil); err == nil {
		t.Fatal("expected error for 429 with rateLimitMaxRetries=-1, got nil")
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("429 attempts with rateLimitMaxRetries=-1 = %d, want 1", got)
	}
	if cNoRateRetry.rateLimit.isBlocked() {
		t.Fatal("rateLimit must not enter blocked state when rateLimitMaxRetries < 0")
	}
	start := time.Now()
	if _, err := cNoRateRetry.Do(context.Background(), http.MethodGet, "/v1/ok", nil); err != nil {
		t.Fatalf("follow-up Do after disabled 429 retry failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("follow-up Do waited %v after disabled 429 retry, want immediate", elapsed)
	}

	attempts.Store(0)
	c2 := New(srv.URL, "token").WithFastRetriesForTest()
	c2.HTTP = srv.Client()
	c2.maxRetries = 2
	c2.rateLimitMaxRetries = 2
	if _, err := c2.Do(context.Background(), http.MethodGet, "/v1/things", nil); err == nil {
		t.Fatal("expected error for 502 with maxRetries=2, got nil")
	}
	if got := attempts.Load(); got != 3 {
		t.Errorf("502 attempts with maxRetries=2 = %d, want 3", got)
	}

	attempts.Store(0)
	if _, err := c2.Do(context.Background(), http.MethodGet, "/v1/rate-limited", nil); err == nil {
		t.Fatal("expected error for 429 with rateLimitMaxRetries=2, got nil")
	}
	if got := attempts.Load(); got != 3 {
		t.Errorf("429 attempts with rateLimitMaxRetries=2 = %d, want 3", got)
	}
}

func TestDoSendsTheProviderUserAgent(t *testing.T) {
	t.Setenv("TF_ACC", "")

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("User-Agent")
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), Version: "0.1.1"}
	if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
		t.Fatal(err)
	}
	if want := "terraform-provider-pb/0.1.1"; got != want {
		t.Errorf("User-Agent = %q, want %q", got, want)
	}
}

func TestDoSendsTheAcceptanceTestUserAgent(t *testing.T) {
	t.Setenv("TF_ACC", "1")

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("User-Agent")
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), Version: "0.1.1"}
	if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
		t.Fatal(err)
	}
	if want := "terraform-provider-pb/acc"; got != want {
		t.Errorf("User-Agent = %q, want %q", got, want)
	}
}

func TestDoSendsTheDevUserAgentWithoutAVersion(t *testing.T) {
	t.Setenv("TF_ACC", "")

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("User-Agent")
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
		t.Fatal(err)
	}
	if want := "terraform-provider-pb/dev"; got != want {
		t.Errorf("User-Agent = %q, want %q", got, want)
	}
}

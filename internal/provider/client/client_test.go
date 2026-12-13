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
			_, _ = w.Write([]byte(`{"_error":"RATE_LIMIT_EXCEEDED"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"123"}`))
	}))
	defer srv.Close()

	now, sleep, sleeps := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
	c := &Client{
		BaseURL: srv.URL,
		Token:   "secret-jwt",
		HTTP:    srv.Client(),
		now:     now,
		sleep:   sleep,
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
	gotSleeps := sleeps()
	if len(gotSleeps) != 1 || gotSleeps[0] != defaultRateLimitInitialWait {
		t.Errorf("sleeps = %v, want [%v]", gotSleeps, defaultRateLimitInitialWait)
	}
}

func TestDoRetries429With60sInitialThen15sProbesUntilRecovery(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		w.Header().Set("RateLimit-Limit", "600")
		if n <= 3 {
			w.Header().Set("RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"_error":"quota exceeded"}`))
			return
		}
		w.Header().Set("RateLimit-Remaining", "599")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"recovered":true}`))
	}))
	defer srv.Close()

	now, sleep, sleeps := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
	c := &Client{
		BaseURL: srv.URL,
		HTTP:    srv.Client(),
		now:     now,
		sleep:   sleep,
	}

	raw, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil)
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if string(raw) != `{"recovered":true}` {
		t.Errorf("body = %q, want %q", string(raw), `{"recovered":true}`)
	}
	if got := attempts.Load(); got != 4 {
		t.Fatalf("attempts = %d, want 4", got)
	}
	wantSleeps := []time.Duration{
		defaultRateLimitInitialWait,
		defaultRateLimitProbeInterval,
		defaultRateLimitProbeInterval,
	}
	gotSleeps := sleeps()
	if len(gotSleeps) != len(wantSleeps) {
		t.Fatalf("sleeps = %v, want %v", gotSleeps, wantSleeps)
	}
	for i := range wantSleeps {
		if gotSleeps[i] != wantSleeps[i] {
			t.Errorf("sleep[%d] = %v, want %v", i, gotSleeps[i], wantSleeps[i])
		}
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
		{"503 custom cap", "60", []time.Duration{12 * time.Second}, 12 * time.Second, http.StatusServiceUnavailable},
		{"429 invalid falls back to 60s", "not-a-date", []time.Duration{defaultRateLimitInitialWait}, 0, http.StatusTooManyRequests},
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
			c := &Client{
				BaseURL:       srv.URL,
				HTTP:          srv.Client(),
				MaxRetryAfter: tc.maxWait,
				now:           now,
				sleep:         sleep,
				jitter:        func(d time.Duration) time.Duration { return d },
			}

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
			c := &Client{
				BaseURL: srv.URL,
				HTTP:    srv.Client(),
				now:     now,
				sleep:   sleep,
			}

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

func TestDoExhausts429MaxRetriesAndReturnsFinalStatusError(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprintf(w, "throttled attempt %d", n)
	}))
	defer srv.Close()

	now, sleep, sleeps := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
	c := &Client{
		BaseURL: srv.URL,
		HTTP:    srv.Client(),
		now:     now,
		sleep:   sleep,
	}

	raw, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil)
	if got := attempts.Load(); got != defaultRateLimitMaxRetries+1 {
		t.Fatalf("attempts = %d, want %d", got, defaultRateLimitMaxRetries+1)
	}
	gotSleeps := sleeps()
	wantSleeps := []time.Duration{
		60 * time.Second,
		15 * time.Second,
		15 * time.Second,
		15 * time.Second,
		15 * time.Second,
		15 * time.Second,
	}
	if len(gotSleeps) != len(wantSleeps) {
		t.Fatalf("sleeps = %v, want %v", gotSleeps, wantSleeps)
	}
	var total time.Duration
	for i, w := range wantSleeps {
		if gotSleeps[i] != w {
			t.Errorf("sleep[%d] = %v, want %v", i, gotSleeps[i], w)
		}
		total += gotSleeps[i]
	}
	if total != 135*time.Second {
		t.Errorf("total wait = %v, want 135s", total)
	}
	var se *StatusError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v (%T), want *StatusError", err, err)
	}
	if se.StatusCode != http.StatusTooManyRequests {
		t.Errorf("StatusCode = %d, want 429", se.StatusCode)
	}
	wantBody := fmt.Sprintf("throttled attempt %d", defaultRateLimitMaxRetries+1)
	if se.Body != wantBody {
		t.Errorf("Body = %q, want %q", se.Body, wantBody)
	}
	if string(raw) != wantBody {
		t.Errorf("raw = %q, want %q", string(raw), wantBody)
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
	if se.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("StatusCode = %d, want 503", se.StatusCode)
	}
	wantBody := fmt.Sprintf("unavailable attempt %d", defaultMaxRetries+1)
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
				InitialBackoff:       5 * time.Second,
				MaxBackoff:           10 * time.Second,
				RateLimitInitialWait: 5 * time.Second,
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

func TestDoRespectsContextCancellationDuringProactivePacing(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.Header().Set("RateLimit-Limit", "10")
		w.Header().Set("RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}

	// First request succeeds and seeds a 13s proactive pacing delay (2 * 65s / 10).
	if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
		t.Fatalf("first Do returned error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()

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
		t.Errorf("attempts = %d, want 1 (second request should cancel before sending)", got)
	}
}

func TestDoConcurrent429SharesCooldownAndSingleProbe(t *testing.T) {
	t.Parallel()

	const (
		workers       = 8
		initialWait   = 80 * time.Millisecond
		probeInterval = 40 * time.Millisecond
	)

	var (
		mu             sync.Mutex
		blockStart     time.Time
		blockedActive  = true
		probeCount     int
		probeTimes     []time.Time
		duringBlockReq int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		now := time.Now()
		if r.URL.Path == "/v1/trigger" {
			if blockStart.IsZero() {
				blockStart = now
			}
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}

		if !blockedActive {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}

		// Requests arriving before the initial cooldown ends should not happen from waiting workers.
		if !blockStart.IsZero() && now.Sub(blockStart) < initialWait-15*time.Millisecond {
			duringBlockReq++
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}

		probeCount++
		probeTimes = append(probeTimes, now)
		if probeCount <= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		blockedActive = false
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := &Client{
		BaseURL:                srv.URL,
		HTTP:                   srv.Client(),
		RateLimitInitialWait:   initialWait,
		RateLimitProbeInterval: probeInterval,
		RateLimitMaxRetries:    6,
	}

	// Prime the shared cooldown with one 429 before launching concurrent workers.
	c.rateLimit.onRateLimited(time.Now(), false, initialWait, probeInterval, 0, false)
	mu.Lock()
	blockStart = time.Now()
	mu.Unlock()

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Errorf("concurrent Do returned error: %v", err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if duringBlockReq != 0 {
		t.Errorf("requests sent during initial cooldown = %d, want 0", duringBlockReq)
	}
	if probeCount != 3 {
		t.Errorf("probeCount = %d, want 3 (two 429 probes then one recovery)", probeCount)
	}
	for i := 1; i < len(probeTimes); i++ {
		gap := probeTimes[i].Sub(probeTimes[i-1])
		if gap < probeInterval/2 {
			t.Errorf("probe %d followed probe %d after only %v (want ~%v)", i+1, i, gap, probeInterval)
		}
	}
}

func TestDoProactivePacingFromRateLimitHeaders(t *testing.T) {
	t.Parallel()

	t.Run("no delay when remaining above 20 percent of limit", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("RateLimit-Limit", "120")
			w.Header().Set("RateLimit-Remaining", "25")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer srv.Close()

		now, sleep, sleeps := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
		c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), now: now, sleep: sleep}

		for range 3 {
			if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
				t.Fatalf("Do returned error: %v", err)
			}
		}
		if got := sleeps(); len(got) != 0 {
			t.Errorf("sleeps = %v, want none when remaining > limit/5", got)
		}
	})

	t.Run("dynamic spacing derived from non-600 RateLimit-Limit", func(t *testing.T) {
		t.Parallel()

		remainingSeq := []string{"24", "10", "0", "100"}
		var idx atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			i := int(idx.Add(1)) - 1
			w.Header().Set("RateLimit-Limit", "120")
			w.Header().Set("RateLimit-Remaining", remainingSeq[i])
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer srv.Close()

		now, sleep, sleeps := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
		c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), now: now, sleep: sleep}

		for range 4 {
			if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
				t.Fatalf("Do returned error: %v", err)
			}
		}

		// With limit=120, base spacing is 65s/120; remaining==0 doubles it to 2*(65s/120).
		baseSpacing := rateLimitWindow / 120
		wantSleeps := []time.Duration{
			baseSpacing,
			baseSpacing,
			2 * baseSpacing,
		}
		gotSleeps := sleeps()
		if len(gotSleeps) != len(wantSleeps) {
			t.Fatalf("sleeps = %v, want %v", gotSleeps, wantSleeps)
		}
		for i := range wantSleeps {
			if gotSleeps[i] != wantSleeps[i] {
				t.Errorf("sleep[%d] = %v, want %v", i, gotSleeps[i], wantSleeps[i])
			}
		}
	})

	t.Run("malformed or missing headers are ignored", func(t *testing.T) {
		t.Parallel()

		headers := [][2]string{
			{"", ""},
			{"abc", "10"},
			{"0", "0"},
			{"-10", "5"},
			{"100", "xyz"},
			{"100", "-1"},
			{"100", ""},
		}
		var idx atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			pair := headers[int(idx.Add(1))-1]
			if pair[0] != "" {
				w.Header().Set("RateLimit-Limit", pair[0])
			}
			if pair[1] != "" {
				w.Header().Set("RateLimit-Remaining", pair[1])
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer srv.Close()

		now, sleep, sleeps := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
		c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), now: now, sleep: sleep}

		for range headers {
			if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
				t.Fatalf("Do returned error: %v", err)
			}
		}
		if got := sleeps(); len(got) != 0 {
			t.Errorf("sleeps = %v, want none for malformed/missing headers", got)
		}
	})

	t.Run("concurrent low-remaining pacing spaces slots without overlap", func(t *testing.T) {
		t.Parallel()

		start := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
		var rl rateLimiter
		h := http.Header{}
		h.Set("RateLimit-Limit", "130")
		h.Set("RateLimit-Remaining", "10")
		rl.onResponse(start, h)

		// Spacing is 65s/130 = 500ms; two back-to-back acquires at start get 500ms and 1s.
		_, w1, _ := rl.acquire(start, 15*time.Second)
		_, w2, _ := rl.acquire(start, 15*time.Second)
		if w1 != 500*time.Millisecond || w2 != time.Second {
			t.Errorf("waits = (%v, %v), want (500ms, 1s)", w1, w2)
		}
		// After the slot expires, acquire at a later time proceeds without waiting.
		_, w3, _ := rl.acquire(start.Add(5*time.Second), 15*time.Second)
		if w3 != 0 {
			t.Errorf("wait after slot passed = %v, want 0", w3)
		}
	})
}

func TestDoProbeRetryAfterAndInFlightCooldownExtension(t *testing.T) {
	t.Parallel()

	t.Run("probe Retry-After overrides probe interval", func(t *testing.T) {
		t.Parallel()

		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch attempts.Add(1) {
			case 1:
				w.WriteHeader(http.StatusTooManyRequests)
			case 2:
				w.Header().Set("Retry-After", "42")
				w.WriteHeader(http.StatusTooManyRequests)
			default:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{}`))
			}
		}))
		defer srv.Close()

		now, sleep, sleeps := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
		c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), now: now, sleep: sleep}

		if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
			t.Fatalf("Do returned error: %v", err)
		}
		want := []time.Duration{defaultRateLimitInitialWait, 42 * time.Second}
		got := sleeps()
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Errorf("sleeps = %v, want %v", got, want)
		}
	})

	t.Run("in-flight non-probe 429 with longer Retry-After extends cooldown", func(t *testing.T) {
		t.Parallel()

		start := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
		var rl rateLimiter
		rl.onRateLimited(start, false, 60*time.Second, 15*time.Second, 0, false)
		rl.onRateLimited(start, false, 60*time.Second, 15*time.Second, 90*time.Second, true)
		_, wait, _ := rl.acquire(start, 15*time.Second)
		if wait != 90*time.Second {
			t.Errorf("wait = %v, want 90s", wait)
		}
	})
}

func TestRetryBackoffCapAndJitterRange(t *testing.T) {
	t.Parallel()

	c := &Client{
		InitialBackoff: 500 * time.Millisecond,
		MaxBackoff:     2 * time.Second,
	}

	for attempt := range 6 {
		d := c.transientRetryDelay(attempt, "")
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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		if r.URL.Path == "/v1/rate-limited" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	c := &Client{
		BaseURL:    srv.URL,
		HTTP:       srv.Client(),
		MaxRetries: -1,
	}
	if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err == nil {
		t.Fatal("expected error for 502 with MaxRetries=-1, got nil")
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("502 attempts with MaxRetries=-1 = %d, want 1", got)
	}

	attempts.Store(0)
	if _, err := c.Do(context.Background(), http.MethodGet, "/v1/rate-limited", nil); err == nil {
		t.Fatal("expected error for 429 with MaxRetries=-1, got nil")
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("429 attempts with MaxRetries=-1 = %d, want 1", got)
	}

	attempts.Store(0)
	cNoRateRetry := &Client{
		BaseURL:             srv.URL,
		HTTP:                srv.Client(),
		RateLimitMaxRetries: -1,
	}
	if _, err := cNoRateRetry.Do(context.Background(), http.MethodGet, "/v1/rate-limited", nil); err == nil {
		t.Fatal("expected error for 429 with RateLimitMaxRetries=-1, got nil")
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("429 attempts with RateLimitMaxRetries=-1 = %d, want 1", got)
	}

	attempts.Store(0)
	c2 := &Client{
		BaseURL:                srv.URL,
		HTTP:                   srv.Client(),
		MaxRetries:             2,
		InitialBackoff:         time.Nanosecond,
		MaxBackoff:             time.Nanosecond,
		RateLimitMaxRetries:    2,
		RateLimitInitialWait:   time.Nanosecond,
		RateLimitProbeInterval: time.Nanosecond,
	}
	if _, err := c2.Do(context.Background(), http.MethodGet, "/v1/things", nil); err == nil {
		t.Fatal("expected error for 502 with MaxRetries=2, got nil")
	}
	if got := attempts.Load(); got != 3 {
		t.Errorf("502 attempts with MaxRetries=2 = %d, want 3", got)
	}

	attempts.Store(0)
	if _, err := c2.Do(context.Background(), http.MethodGet, "/v1/rate-limited", nil); err == nil {
		t.Fatal("expected error for 429 with RateLimitMaxRetries=2, got nil")
	}
	if got := attempts.Load(); got != 3 {
		t.Errorf("429 attempts with RateLimitMaxRetries=2 = %d, want 3", got)
	}
}

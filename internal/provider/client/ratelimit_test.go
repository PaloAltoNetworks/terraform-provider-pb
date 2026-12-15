// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDo429CooldownExceedingHTTPClientTimeoutSucceeds(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "token")
	c.HTTP.Timeout = 50 * time.Millisecond
	c.rateLimitInitialWait = 150 * time.Millisecond

	raw, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil)
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if string(raw) != `{"ok":true}` {
		t.Errorf("body = %q, want %q", string(raw), `{"ok":true}`)
	}
	if got := attempts.Load(); got != 2 {
		t.Errorf("attempts = %d, want 2", got)
	}
}

func TestDoProactivePacingExceedingHTTPClientTimeoutSucceeds(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			// Limit=400, remaining=0 sets spacing to 2*(65s/400) = 325ms, which exceeds the 50ms HTTP timeout.
			w.Header().Set("RateLimit-Limit", "400")
			w.Header().Set("RateLimit-Remaining", "0")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"paced":true}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "token")
	c.HTTP.Timeout = 50 * time.Millisecond

	if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
		t.Fatalf("first Do returned error: %v", err)
	}
	start := time.Now()
	raw, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("paced Do returned error: %v", err)
	}
	if string(raw) != `{"paced":true}` {
		t.Errorf("body = %q, want %q", string(raw), `{"paced":true}`)
	}
	if elapsed < 100*time.Millisecond {
		t.Errorf("elapsed = %v, expected pacing wait longer than 50ms HTTP timeout", elapsed)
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
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), now: now, sleep: sleep}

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
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), now: now, sleep: sleep}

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
	if se.Body != wantBody || string(raw) != wantBody {
		t.Errorf("body = (%q, %q), want %q", se.Body, string(raw), wantBody)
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

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		now := time.Now()
		if !blockedActive {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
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
		rateLimitInitialWait:   initialWait,
		rateLimitProbeInterval: probeInterval,
		rateLimitMaxRetries:    6,
	}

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

func TestDoProbeRecoveryImmediatelyWakesWaitingWorkersAndClearsStaleQuota(t *testing.T) {
	t.Parallel()

	const (
		workers       = 4
		initialWait   = 40 * time.Millisecond
		probeInterval = 5 * time.Second
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := &Client{
		BaseURL:                srv.URL,
		HTTP:                   srv.Client(),
		rateLimitInitialWait:   initialWait,
		rateLimitProbeInterval: probeInterval,
	}

	// Seed low remaining quota (13s spacing) before entering cooldown to verify recovery clears stale quota.
	lowQuota := http.Header{}
	lowQuota.Set("RateLimit-Limit", "10")
	lowQuota.Set("RateLimit-Remaining", "0")
	c.rateLimit.onResponse(time.Now(), lowQuota)
	c.rateLimit.onRateLimited(time.Now(), false, initialWait, probeInterval, 0, false)

	start := time.Now()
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
	elapsed := time.Since(start)

	for err := range errs {
		if err != nil {
			t.Fatalf("Do returned error: %v", err)
		}
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("waiting workers took %v after probe 200, want < 500ms", elapsed)
	}
	if c.rateLimit.isBlocked() {
		t.Fatal("rateLimit remained blocked after probe 200")
	}

	followUpStart := time.Now()
	if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
		t.Fatalf("follow-up Do returned error: %v", err)
	}
	if d := time.Since(followUpStart); d >= 500*time.Millisecond {
		t.Errorf("follow-up Do waited %v after recovery, want immediate", d)
	}
}

func TestDoProbe502DoesNotClearShared429Cooldown(t *testing.T) {
	t.Parallel()

	const (
		workers       = 4
		initialWait   = 40 * time.Millisecond
		probeInterval = 120 * time.Millisecond
	)

	var (
		mu         sync.Mutex
		calls      int
		firstProbe time.Time
		secondCall time.Time
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		now := time.Now()
		if calls == 1 {
			firstProbe = now
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if calls == 2 {
			secondCall = now
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := &Client{
		BaseURL:                srv.URL,
		HTTP:                   srv.Client(),
		initialBackoff:         10 * time.Millisecond,
		maxBackoff:             20 * time.Millisecond,
		rateLimitInitialWait:   initialWait,
		rateLimitProbeInterval: probeInterval,
	}
	c.rateLimit.onRateLimited(time.Now(), false, initialWait, probeInterval, 0, false)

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
			t.Fatalf("Do returned error: %v", err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if calls < workers+1 {
		t.Fatalf("calls = %d, want at least %d", calls, workers+1)
	}
	// If the 502 probe cleared r.blocked, waiting workers would stampede immediately instead of waiting for probeInterval.
	if gap := secondCall.Sub(firstProbe); gap < probeInterval/2 {
		t.Errorf("second call arrived %v after 502 probe, want >= %v (cooldown must stay active)", gap, probeInterval/2)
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
		wantSleeps := []time.Duration{baseSpacing, baseSpacing, 2 * baseSpacing}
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

	t.Run("malformed headers preserve prior valid pacing state", func(t *testing.T) {
		t.Parallel()

		base := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
		badPairs := [][2]string{
			{"", ""},
			{"", "5"},
			{"100", ""},
			{"abc", "5"},
			{"0", "5"},
			{"-10", "5"},
			{"100", "xyz"},
			{"100", "-1"},
		}
		for _, pair := range badPairs {
			var rl rateLimiter
			valid := http.Header{}
			valid.Set("RateLimit-Limit", "130")
			valid.Set("RateLimit-Remaining", "10")
			rl.onResponse(base, valid)

			bad := http.Header{}
			if pair[0] != "" {
				bad.Set("RateLimit-Limit", pair[0])
			}
			if pair[1] != "" {
				bad.Set("RateLimit-Remaining", pair[1])
			}
			rl.onResponse(base, bad)

			isProbe, wait, _ := rl.acquire(base, 15*time.Second)
			if isProbe || wait != 500*time.Millisecond {
				t.Errorf("after malformed headers %v: acquire = (%v, %v), want (false, 500ms)", pair, isProbe, wait)
			}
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
		_, w3, _ := rl.acquire(start.Add(5*time.Second), 15*time.Second)
		if w3 != 0 {
			t.Errorf("wait after slot passed = %v, want 0", w3)
		}
	})
}

func TestRateLimiterProbeAndNonProbe429Distinction(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)

	t.Run("probe 429 with shorter Retry-After shortens cooldown unlike non-probe", func(t *testing.T) {
		t.Parallel()

		var probeRL rateLimiter
		probeRL.onRateLimited(start, false, 60*time.Second, 15*time.Second, 0, false)
		// Non-probe 429 with shorter Retry-After (10s < 60s) must keep the existing 60s cooldown.
		probeRL.onRateLimited(start, false, 60*time.Second, 15*time.Second, 10*time.Second, true)
		isProbe, wait, _ := probeRL.acquire(start, 15*time.Second)
		if isProbe || wait != 60*time.Second {
			t.Fatalf("after non-probe shorter Retry-After: acquire = (%v, %v), want (false, 60s)", isProbe, wait)
		}
		// Probe 429 with shorter Retry-After (10s) sets blockedUntil directly to now+10s.
		probeRL.onRateLimited(start, true, 60*time.Second, 15*time.Second, 10*time.Second, true)
		isProbe, wait, _ = probeRL.acquire(start, 15*time.Second)
		if isProbe || wait != 10*time.Second {
			t.Fatalf("after probe shorter Retry-After: acquire = (%v, %v), want (false, 10s)", isProbe, wait)
		}
	})

	t.Run("probe 429 without Retry-After extends cooldown by probeInterval unlike non-probe", func(t *testing.T) {
		t.Parallel()

		var rl rateLimiter
		rl.onRateLimited(start, false, 5*time.Second, 15*time.Second, 0, false)
		// Non-probe 429 without Retry-After leaves the 5s cooldown untouched.
		rl.onRateLimited(start, false, 5*time.Second, 15*time.Second, 0, false)
		_, wait, _ := rl.acquire(start, 15*time.Second)
		if wait != 5*time.Second {
			t.Fatalf("after non-probe 429 without Retry-After: wait = %v, want 5s", wait)
		}
		// Probe 429 without Retry-After extends blockedUntil to now+15s.
		rl.onRateLimited(start, true, 5*time.Second, 15*time.Second, 0, false)
		_, wait, _ = rl.acquire(start, 15*time.Second)
		if wait != 15*time.Second {
			t.Fatalf("after probe 429 without Retry-After: wait = %v, want 15s", wait)
		}
	})

	t.Run("acquire reports isProbe only when claiming an expired cooldown slot", func(t *testing.T) {
		t.Parallel()

		var rl rateLimiter
		isProbe, wait, unblocked := rl.acquire(start, 15*time.Second)
		if isProbe || wait != 0 || unblocked != nil {
			t.Fatalf("unblocked acquire = (%v, %v, %v), want (false, 0, nil)", isProbe, wait, unblocked)
		}

		rl.onRateLimited(start, false, 60*time.Second, 15*time.Second, 0, false)
		isProbe, wait, unblocked = rl.acquire(start.Add(10*time.Second), 15*time.Second)
		if isProbe || wait != 50*time.Second || unblocked == nil {
			t.Fatalf("during cooldown acquire = (%v, %v, %v), want (false, 50s, non-nil)", isProbe, wait, unblocked)
		}

		// At cooldown expiry, one caller claims the probe slot; a second caller at the same instant must wait.
		expiry := start.Add(60 * time.Second)
		isProbe, wait, unblocked = rl.acquire(expiry, 15*time.Second)
		if !isProbe || wait != 0 || unblocked != nil {
			t.Fatalf("probe acquire = (%v, %v, %v), want (true, 0, nil)", isProbe, wait, unblocked)
		}
		isProbe, wait, unblocked = rl.acquire(expiry, 15*time.Second)
		if isProbe || wait != 15*time.Second || unblocked == nil {
			t.Fatalf("follower acquire = (%v, %v, %v), want (false, 15s, non-nil)", isProbe, wait, unblocked)
		}
	})

	t.Run("in-flight non-probe 429 with longer Retry-After extends cooldown", func(t *testing.T) {
		t.Parallel()

		var rl rateLimiter
		rl.onRateLimited(start, false, 60*time.Second, 15*time.Second, 0, false)
		rl.onRateLimited(start, false, 60*time.Second, 15*time.Second, 90*time.Second, true)
		_, wait, _ := rl.acquire(start, 15*time.Second)
		if wait != 90*time.Second {
			t.Errorf("wait = %v, want 90s", wait)
		}
	})

	t.Run("probe Retry-After overrides probe interval end to end", func(t *testing.T) {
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

		now, sleep, sleeps := newFakeClock(start)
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
}

func TestBeforeRequestPacedWaiterReChecksBlockAfterConcurrent429(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	cur := start
	var sleeps []time.Duration

	c := &Client{
		now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return cur
		},
	}

	// Seed low-remaining quota so the first acquire returns a 500ms pacing wait with unblocked == nil.
	lowQuota := http.Header{}
	lowQuota.Set("RateLimit-Limit", "130")
	lowQuota.Set("RateLimit-Remaining", "10")
	c.rateLimit.onResponse(start, lowQuota)

	c.sleep = func(_ context.Context, d time.Duration) error {
		mu.Lock()
		sleeps = append(sleeps, d)
		cur = cur.Add(d)
		now := cur
		firstSleep := len(sleeps) == 1
		mu.Unlock()
		// Simulate a concurrent worker hitting 429 while this goroutine waited for its pacing slot.
		if firstSleep {
			c.rateLimit.onRateLimited(now, false, 60*time.Second, 15*time.Second, 0, false)
		}
		return nil
	}

	isProbe, err := c.beforeRequest(context.Background())
	if err != nil {
		t.Fatalf("beforeRequest returned error: %v", err)
	}
	if !isProbe {
		t.Errorf("isProbe = false, want true after waiting out concurrent 429 cooldown")
	}
	wantSleeps := []time.Duration{500 * time.Millisecond, 60 * time.Second}
	if len(sleeps) != len(wantSleeps) || sleeps[0] != wantSleeps[0] || sleeps[1] != wantSleeps[1] {
		t.Fatalf("sleeps = %v, want %v", sleeps, wantSleeps)
	}
}

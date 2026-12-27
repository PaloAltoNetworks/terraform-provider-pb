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

	c := New(srv.URL, "token", "")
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
			// Limit=400, remaining=100 (reserve=20, usable=80) yields 65s/80 = 812.5ms, exceeding the 50ms HTTP timeout.
			w.Header().Set("RateLimit-Limit", "400")
			w.Header().Set("RateLimit-Remaining", "100")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"paced":true}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "token", "")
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

func TestDoRetries429With60sInitialThen30sProbesUntilRecovery(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		w.Header().Set("RateLimit-Limit", "600")
		if n <= 3 {
			w.Header().Set("RateLimit-Remaining", "0")
			w.Header().Set("Retry-After", "1.0")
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
		w.Header().Set("Retry-After", "1.0")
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
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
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
	if total != 330*time.Second {
		t.Errorf("total wait = %v, want 330s", total)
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

	// Seed low remaining quota before entering cooldown to verify recovery clears stale quota.
	lowQuota := http.Header{}
	lowQuota.Set("RateLimit-Limit", "10")
	lowQuota.Set("RateLimit-Remaining", "0")
	c.rateLimit.onResponse(time.Now(), false, lowQuota)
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

	t.Run("no delay when remaining above 50 percent of limit", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("RateLimit-Limit", "120")
			w.Header().Set("RateLimit-Remaining", "61")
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
			t.Errorf("sleeps = %v, want none when remaining > limit/2", got)
		}
	})

	t.Run("dynamic spacing stretches across remaining window and resets on new window", func(t *testing.T) {
		t.Parallel()

		// Limit=120 has reserve=6; remaining=60 (usable=54) paces across 65s, remaining=16 (usable=10) stretches, remaining=5 pauses until window end, then remaining=119 resets.
		remainingSeq := []string{"60", "16", "5", "119", "118"}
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

		for range len(remainingSeq) {
			if _, err := c.Do(context.Background(), http.MethodGet, "/v1/things", nil); err != nil {
				t.Fatalf("Do returned error: %v", err)
			}
		}

		sleep1 := rateLimitWindow / 54
		sleep2 := (rateLimitWindow - sleep1) / 10
		sleep3 := rateLimitWindow - sleep1 - sleep2
		wantSleeps := []time.Duration{sleep1, sleep2, sleep3}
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

	t.Run("window rollover pause staggers 10 concurrent workers by base spacing instead of stacking timeLeft", func(t *testing.T) {
		t.Parallel()

		start := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
		var rl rateLimiter
		seed := http.Header{}
		seed.Set("RateLimit-Limit", "600")
		seed.Set("RateLimit-Remaining", "599")
		rl.onResponse(start, false, seed)

		// At t+20s remaining drops to reserve (20), leaving 45s in the 65s window.
		at20s := start.Add(20 * time.Second)
		low := http.Header{}
		low.Set("RateLimit-Limit", "600")
		low.Set("RateLimit-Remaining", "20")
		rl.onResponse(at20s, false, low)

		baseSpacing := rateLimitWindow / 600
		timeLeft := 45 * time.Second
		for i := range 10 {
			isProbe, wait, unblocked := rl.acquire(at20s, 65*time.Second)
			want := timeLeft + time.Duration(i)*baseSpacing
			if isProbe || unblocked != nil || wait != want {
				t.Fatalf("worker %d: acquire = (%v, %v, %v), want (false, %v, nil)", i, isProbe, wait, unblocked, want)
			}
		}

		// Once worker 1 succeeds at windowEnd with fresh quota, pacing resets immediately.
		windowEnd := start.Add(rateLimitWindow)
		fresh := http.Header{}
		fresh.Set("RateLimit-Limit", "600")
		fresh.Set("RateLimit-Remaining", "599")
		rl.onResponse(windowEnd, false, fresh)
		_, wait, _ := rl.acquire(windowEnd, 65*time.Second)
		if wait != 0 {
			t.Errorf("wait after window rollover reset = %v, want 0", wait)
		}
	})

	t.Run("window resets by elapsed duration even when remaining stays low", func(t *testing.T) {
		t.Parallel()

		start := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
		var rl rateLimiter
		h := http.Header{}
		h.Set("RateLimit-Limit", "120")
		h.Set("RateLimit-Remaining", "16")
		rl.onResponse(start, false, h)

		// After full window passes, a response starts a fresh 65s window anchored at the new timestamp.
		later := start.Add(rateLimitWindow)
		rl.onResponse(later, false, h)
		_, wait, _ := rl.acquire(later, 65*time.Second)
		want := rateLimitWindow / 10
		if wait != want {
			t.Errorf("wait after elapsed window reset = %v, want %v", wait, want)
		}
	})

	t.Run("small limits compute safe reserve and pace cleanly", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			limit int
			want  int
		}{
			{limit: 5, want: 0},
			{limit: 9, want: 0},
			{limit: 10, want: 1},
			{limit: 120, want: 6},
			{limit: 600, want: 20},
			{limit: 2000, want: 20},
		} {
			if got := quotaReserve(tc.limit); got != tc.want {
				t.Errorf("quotaReserve(%d) = %d, want %d", tc.limit, got, tc.want)
			}
		}

		start := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
		var rl rateLimiter
		h := http.Header{}
		h.Set("RateLimit-Limit", "6")
		h.Set("RateLimit-Remaining", "2")
		rl.onResponse(start, false, h)

		_, wait, _ := rl.acquire(start, 65*time.Second)
		want := rateLimitWindow / 2
		if wait != want {
			t.Errorf("small limit wait = %v, want %v", wait, want)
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
		// Limit=130 has reserve=6; remaining=16 leaves usable=10, spacing = 65s/10 = 6.5s.
		wantWait := rateLimitWindow / 10
		for _, pair := range badPairs {
			var rl rateLimiter
			valid := http.Header{}
			valid.Set("RateLimit-Limit", "130")
			valid.Set("RateLimit-Remaining", "16")
			rl.onResponse(base, false, valid)

			bad := http.Header{}
			if pair[0] != "" {
				bad.Set("RateLimit-Limit", pair[0])
			}
			if pair[1] != "" {
				bad.Set("RateLimit-Remaining", pair[1])
			}
			rl.onResponse(base, false, bad)

			isProbe, wait, _ := rl.acquire(base, 65*time.Second)
			if isProbe || wait != wantWait {
				t.Errorf("after malformed headers %v: acquire = (%v, %v), want (false, %v)", pair, isProbe, wait, wantWait)
			}
		}
	})

	t.Run("concurrent mid-window pacing spaces slots without overlap and clamps at window end", func(t *testing.T) {
		t.Parallel()

		start := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
		var rl rateLimiter
		h := http.Header{}
		h.Set("RateLimit-Limit", "130")
		h.Set("RateLimit-Remaining", "16")
		rl.onResponse(start, false, h)

		// Limit=130 (reserve=6), remaining=16 (usable=10): spacing = 65s/10 = 6.5s.
		spacing := rateLimitWindow / 10
		_, w1, _ := rl.acquire(start, 65*time.Second)
		_, w2, _ := rl.acquire(start, 65*time.Second)
		if w1 != spacing || w2 != 2*spacing {
			t.Errorf("waits = (%v, %v), want (%v, %v)", w1, w2, spacing, 2*spacing)
		}

		// Once slots reach windowEnd, a late caller after windowEnd falls back to baseSpacing without stacking.
		afterWindow := start.Add(rateLimitWindow + time.Second)
		_, w3, _ := rl.acquire(afterWindow, 65*time.Second)
		if w3 != 0 {
			t.Errorf("wait after window passed = %v, want 0", w3)
		}
		_, w4, _ := rl.acquire(afterWindow, 65*time.Second)
		if wantBase := rateLimitWindow / 130; w4 != wantBase {
			t.Errorf("follow-up wait after window passed = %v, want %v", w4, wantBase)
		}
	})

	t.Run("mid-window spacing never drops below baseSpacing near window end", func(t *testing.T) {
		t.Parallel()

		start := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
		var rl rateLimiter
		seed := http.Header{}
		seed.Set("RateLimit-Limit", "130")
		seed.Set("RateLimit-Remaining", "100")
		rl.onResponse(start, false, seed)

		// 1s before windowEnd with usable=50: timeLeft/usable = 20ms < baseSpacing (500ms), so baseSpacing applies and clamps at windowEnd.
		nearEnd := start.Add(rateLimitWindow - time.Second)
		low := http.Header{}
		low.Set("RateLimit-Limit", "130")
		low.Set("RateLimit-Remaining", "56")
		rl.onResponse(nearEnd, false, low)

		baseSpacing := rateLimitWindow / 130
		_, w1, _ := rl.acquire(nearEnd, 65*time.Second)
		_, w2, _ := rl.acquire(nearEnd, 65*time.Second)
		if w1 != baseSpacing || w2 != time.Second {
			t.Errorf("near-end waits = (%v, %v), want (%v, 1s)", w1, w2, baseSpacing)
		}
	})
}

func TestRateLimiterStaleInFlight200DoesNotClearBlock(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)

	t.Run("non-probe 200 with remaining 0 leaves block active", func(t *testing.T) {
		t.Parallel()

		var rl rateLimiter
		rl.onRateLimited(start, false, 65*time.Second, 65*time.Second, 0, false)
		_, _, unblocked := rl.acquire(start, 65*time.Second)

		zeroRem := http.Header{}
		zeroRem.Set("RateLimit-Limit", "600")
		zeroRem.Set("RateLimit-Remaining", "0")
		rl.onResponse(start.Add(time.Second), false, zeroRem)

		if !rl.isBlocked() {
			t.Fatal("stale in-flight 200 with remaining=0 must not clear block")
		}
		select {
		case <-unblocked:
			t.Fatal("unblocked channel must stay open after stale in-flight 200 with remaining=0")
		default:
		}
	})

	t.Run("non-probe 200 without quota headers leaves block active", func(t *testing.T) {
		t.Parallel()

		var rl rateLimiter
		rl.onRateLimited(start, false, 65*time.Second, 65*time.Second, 0, false)
		rl.onResponse(start.Add(time.Second), false, http.Header{})

		if !rl.isBlocked() {
			t.Fatal("stale in-flight 200 without quota headers must not clear block")
		}
	})

	t.Run("probe 200 with remaining 0 leaves block active", func(t *testing.T) {
		t.Parallel()

		var rl rateLimiter
		rl.onRateLimited(start, false, 65*time.Second, 65*time.Second, 0, false)
		zeroRem := http.Header{}
		zeroRem.Set("RateLimit-Limit", "600")
		zeroRem.Set("RateLimit-Remaining", "0")
		rl.onResponse(start.Add(65*time.Second), true, zeroRem)

		if !rl.isBlocked() {
			t.Fatal("probe 200 with remaining=0 must not clear block")
		}
	})

	t.Run("probe 200 with remaining > 0 clears block and wakes waiters", func(t *testing.T) {
		t.Parallel()

		var rl rateLimiter
		rl.onRateLimited(start, false, 65*time.Second, 65*time.Second, 0, false)
		_, _, unblocked := rl.acquire(start, 65*time.Second)

		fresh := http.Header{}
		fresh.Set("RateLimit-Limit", "600")
		fresh.Set("RateLimit-Remaining", "599")
		rl.onResponse(start.Add(65*time.Second), true, fresh)

		if rl.isBlocked() {
			t.Fatal("probe 200 with remaining > 0 must clear block")
		}
		select {
		case <-unblocked:
		default:
			t.Fatal("unblocked channel must close when probe 200 recovers with remaining > 0")
		}
	})

	t.Run("probe 200 without quota headers clears block and wakes waiters", func(t *testing.T) {
		t.Parallel()

		var rl rateLimiter
		rl.onRateLimited(start, false, 65*time.Second, 65*time.Second, 0, false)
		_, _, unblocked := rl.acquire(start, 65*time.Second)

		rl.onResponse(start.Add(65*time.Second), true, http.Header{})

		if rl.isBlocked() {
			t.Fatal("probe 200 without quota headers must clear block")
		}
		select {
		case <-unblocked:
		default:
			t.Fatal("unblocked channel must close when probe 200 succeeds without quota headers")
		}
	})

	t.Run("non-probe 200 with remaining > 0 clears block", func(t *testing.T) {
		t.Parallel()

		var rl rateLimiter
		rl.onRateLimited(start, false, 65*time.Second, 65*time.Second, 0, false)
		_, _, unblocked := rl.acquire(start, 65*time.Second)

		fresh := http.Header{}
		fresh.Set("RateLimit-Limit", "600")
		fresh.Set("RateLimit-Remaining", "599")
		rl.onResponse(start.Add(time.Second), false, fresh)

		if rl.isBlocked() {
			t.Fatal("non-probe 200 with remaining > 0 must clear block")
		}
		select {
		case <-unblocked:
		default:
			t.Fatal("unblocked channel must close when non-probe 200 reports remaining > 0")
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

	// Seed low-remaining quota so the first acquire returns a 6.5s pacing wait (65s/(16-6)) with unblocked == nil.
	lowQuota := http.Header{}
	lowQuota.Set("RateLimit-Limit", "130")
	lowQuota.Set("RateLimit-Remaining", "16")
	c.rateLimit.onResponse(start, false, lowQuota)

	c.sleep = func(_ context.Context, d time.Duration) error {
		mu.Lock()
		sleeps = append(sleeps, d)
		cur = cur.Add(d)
		now := cur
		firstSleep := len(sleeps) == 1
		mu.Unlock()
		// Simulate a concurrent worker hitting 429 while this goroutine waited for its pacing slot.
		if firstSleep {
			c.rateLimit.onRateLimited(now, false, 65*time.Second, 65*time.Second, 0, false)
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
	wantSleeps := []time.Duration{rateLimitWindow / 10, 65 * time.Second}
	if len(sleeps) != len(wantSleeps) || sleeps[0] != wantSleeps[0] || sleeps[1] != wantSleeps[1] {
		t.Fatalf("sleeps = %v, want %v", sleeps, wantSleeps)
	}
}

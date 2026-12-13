// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	rateLimitWindow        = 65 * time.Second
	pacingThresholdDivisor = 5
)

// rateLimiter coordinates client-wide 429 cooldowns, single-probe recovery, and proactive pacing across goroutines.
type rateLimiter struct {
	mu           sync.Mutex
	blocked      bool
	blockedUntil time.Time
	unblocked    chan struct{}
	nextSlot     time.Time
	limit        int
	remaining    int
	hasQuota     bool
}

func (r *rateLimiter) acquire(now time.Time, probeInterval time.Duration) (isProbe bool, wait time.Duration, unblocked <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.blocked {
		if now.Before(r.blockedUntil) {
			return false, r.blockedUntil.Sub(now), r.unblocked
		}
		// Claim the next probe slot so only one goroutine probes per probeInterval.
		r.blockedUntil = now.Add(probeInterval)
		return true, 0, nil
	}

	spacing := r.pacingDelayLocked()
	if spacing <= 0 {
		return false, 0, nil
	}
	slot := r.nextSlot
	if slot.Before(now) {
		slot = now
	}
	r.nextSlot = slot.Add(spacing)
	return false, slot.Sub(now), nil
}

func (r *rateLimiter) isBlocked() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.blocked
}

func (r *rateLimiter) onRateLimited(now time.Time, isProbe bool, initialWait, probeInterval, retryAfter time.Duration, hasRetryAfter bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.blocked {
		wait := initialWait
		if hasRetryAfter {
			wait = retryAfter
		}
		r.blocked = true
		r.blockedUntil = now.Add(wait)
		r.unblocked = make(chan struct{})
		return
	}

	if isProbe {
		if hasRetryAfter {
			r.blockedUntil = now.Add(retryAfter)
			return
		}
		if target := now.Add(probeInterval); target.After(r.blockedUntil) {
			r.blockedUntil = target
		}
		return
	}

	if hasRetryAfter {
		if target := now.Add(retryAfter); target.After(r.blockedUntil) {
			r.blockedUntil = target
		}
	}
}

func (r *rateLimiter) onResponse(now time.Time, h http.Header) {
	limit, remaining, hasQuota := parseRateLimitHeaders(h)

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.blocked {
		r.blocked = false
		r.blockedUntil = time.Time{}
		r.hasQuota = false
		r.nextSlot = time.Time{}
		if r.unblocked != nil {
			close(r.unblocked)
			r.unblocked = nil
		}
	}

	if !hasQuota {
		return
	}

	r.limit = limit
	r.remaining = remaining
	r.hasQuota = true
	spacing := r.pacingDelayLocked()
	if spacing <= 0 {
		r.nextSlot = time.Time{}
		return
	}
	if next := now.Add(spacing); next.After(r.nextSlot) {
		r.nextSlot = next
	}
}

func (r *rateLimiter) pacingDelayLocked() time.Duration {
	if !r.hasQuota || r.limit <= 0 {
		return 0
	}
	if r.remaining > r.limit/pacingThresholdDivisor {
		return 0
	}
	spacing := rateLimitWindow / time.Duration(r.limit)
	if r.remaining == 0 {
		spacing *= 2
	}
	return spacing
}

func parseRateLimitHeaders(h http.Header) (limit, remaining int, ok bool) {
	limitStr := strings.TrimSpace(h.Get("RateLimit-Limit"))
	remStr := strings.TrimSpace(h.Get("RateLimit-Remaining"))
	if limitStr == "" || remStr == "" {
		return 0, 0, false
	}
	l, err := strconv.Atoi(limitStr)
	if err != nil || l <= 0 {
		return 0, 0, false
	}
	rem, err := strconv.Atoi(remStr)
	if err != nil || rem < 0 {
		return 0, 0, false
	}
	return l, rem, true
}

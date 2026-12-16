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
	pacingThresholdDivisor = 2
	reserveDivisor         = 20
	maxQuotaReserve        = 20
	minSmallReserveLimit   = 10
)

// rateLimiter coordinates client-wide 429 cooldowns, single-probe recovery, and window-aware proactive pacing across goroutines.
type rateLimiter struct {
	mu           sync.Mutex
	blocked      bool
	blockedUntil time.Time
	unblocked    chan struct{}
	nextSlot     time.Time
	windowStart  time.Time
	limit        int
	remaining    int
	hasQuota     bool
}

func (r *rateLimiter) acquire(now time.Time, probeInterval time.Duration) (isProbe bool, wait time.Duration, unblocked <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.blocked {
		return r.acquireBlockedLocked(now, probeInterval)
	}
	return false, r.acquirePacedLocked(now), nil
}

func (r *rateLimiter) acquireBlockedLocked(now time.Time, probeInterval time.Duration) (bool, time.Duration, <-chan struct{}) {
	if now.Before(r.blockedUntil) {
		return false, r.blockedUntil.Sub(now), r.unblocked
	}
	// Claim the next probe slot so only one goroutine probes per probeInterval.
	r.blockedUntil = now.Add(probeInterval)
	return true, 0, nil
}

func (r *rateLimiter) acquirePacedLocked(now time.Time) time.Duration {
	if !r.shouldPaceLocked() {
		return 0
	}
	baseSpacing := rateLimitWindow / time.Duration(r.limit)
	windowEnd := r.windowStart.Add(rateLimitWindow)
	if r.remaining <= quotaReserve(r.limit) {
		return r.scheduleSlotLocked(now, maxTime(now, windowEnd), baseSpacing, time.Time{})
	}
	if !maxTime(r.nextSlot, now).Before(windowEnd) {
		return r.scheduleSlotLocked(now, now, baseSpacing, time.Time{})
	}
	return r.scheduleSlotLocked(now, now, r.midWindowSpacingLocked(now, windowEnd, baseSpacing), windowEnd)
}

func (r *rateLimiter) scheduleSlotLocked(now, earliest time.Time, step time.Duration, capNext time.Time) time.Duration {
	slot := maxTime(r.nextSlot, earliest)
	next := slot.Add(step)
	if !capNext.IsZero() && next.After(capNext) {
		next = capNext
	}
	r.nextSlot = next
	return slot.Sub(now)
}

func (r *rateLimiter) isBlocked() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.blocked
}

func (r *rateLimiter) onRateLimited(now time.Time, isProbe bool, initialWait, probeInterval, retryAfter time.Duration, hasRetryAfter bool) (entered bool, wait time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.blocked {
		wait = initialWait
		if hasRetryAfter {
			wait = retryAfter
		}
		r.blocked = true
		r.blockedUntil = now.Add(wait)
		r.unblocked = make(chan struct{})
		return true, wait
	}

	if isProbe {
		if hasRetryAfter {
			r.blockedUntil = now.Add(retryAfter)
			return false, retryAfter
		}
		if target := now.Add(probeInterval); target.After(r.blockedUntil) {
			r.blockedUntil = target
		}
		return false, r.blockedUntil.Sub(now)
	}

	if hasRetryAfter {
		if target := now.Add(retryAfter); target.After(r.blockedUntil) {
			r.blockedUntil = target
		}
	}
	return false, r.blockedUntil.Sub(now)
}

func (r *rateLimiter) onResponse(now time.Time, isProbe bool, h http.Header) {
	limit, remaining, hasQuota := parseRateLimitHeaders(h)

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.blocked {
		if !shouldUnblock(isProbe, hasQuota, remaining) {
			return
		}
		r.clearBlockLocked()
	}

	if !hasQuota {
		return
	}

	if r.isNewWindowLocked(now, remaining) {
		r.windowStart = now
		r.nextSlot = time.Time{}
	}
	r.limit = limit
	r.remaining = remaining
	r.hasQuota = true
	r.updateNextSlotLocked(now)
}

func shouldUnblock(isProbe, hasQuota bool, remaining int) bool {
	if hasQuota {
		return remaining > 0
	}
	return isProbe
}

func (r *rateLimiter) clearBlockLocked() {
	r.blocked = false
	r.blockedUntil = time.Time{}
	r.hasQuota = false
	r.windowStart = time.Time{}
	r.nextSlot = time.Time{}
	if r.unblocked != nil {
		close(r.unblocked)
		r.unblocked = nil
	}
}

func (r *rateLimiter) isNewWindowLocked(now time.Time, remaining int) bool {
	if r.windowStart.IsZero() {
		return true
	}
	if r.hasQuota && remaining > r.remaining {
		return true
	}
	return now.Sub(r.windowStart) >= rateLimitWindow
}

func (r *rateLimiter) updateNextSlotLocked(now time.Time) {
	if !r.shouldPaceLocked() {
		r.nextSlot = time.Time{}
		return
	}
	if r.remaining <= quotaReserve(r.limit) {
		return
	}
	windowEnd := r.windowStart.Add(rateLimitWindow)
	baseSpacing := rateLimitWindow / time.Duration(r.limit)
	next := now.Add(r.midWindowSpacingLocked(now, windowEnd, baseSpacing))
	if next.After(windowEnd) {
		next = windowEnd
	}
	if next.After(r.nextSlot) {
		r.nextSlot = next
	}
}

func (r *rateLimiter) shouldPaceLocked() bool {
	return r.hasQuota && r.limit > 0 && r.remaining <= r.limit/pacingThresholdDivisor
}

func (r *rateLimiter) midWindowSpacingLocked(now, windowEnd time.Time, baseSpacing time.Duration) time.Duration {
	usable := r.remaining - quotaReserve(r.limit)
	return max(windowEnd.Sub(now)/time.Duration(usable), baseSpacing)
}

func quotaReserve(limit int) int {
	if limit < minSmallReserveLimit {
		return 0
	}
	return min(max(limit/reserveDivisor, 1), maxQuotaReserve)
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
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

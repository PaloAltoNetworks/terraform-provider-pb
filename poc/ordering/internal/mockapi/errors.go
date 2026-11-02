// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi

import (
	"crypto/rand"
	"errors"
)

// Sentinel errors; every returned error wraps one, so callers use errors.Is.
var (
	ErrNotFound        = errors.New("not found")
	ErrInvalid         = errors.New("invalid request")
	ErrConcurrentWrite = errors.New("another write to this policy is in progress")
	ErrSectionNotEmpty = errors.New("section still has rules")
	// ErrOrderMismatch means a reorder does not list exactly the items it must:
	// one is missing or does not exist. After a concurrent write that is a
	// stale order, which the caller can rebuild from a fresh read.
	ErrOrderMismatch = errors.New("order does not match the policy's items")
)

// Crockford base32, the alphabet ULID-style ids use.
const idAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Opaque on purpose, like the real ids, so plans are judged on what users see.
func newID(prefix string) string {
	buf := make([]byte, 26)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	for i, b := range buf {
		buf[i] = idAlphabet[int(b)%len(idAlphabet)]
	}
	return prefix + string(buf)
}

func newRuleID() string    { return newID("0RL") }
func newSectionID() string { return newID("0SR") }

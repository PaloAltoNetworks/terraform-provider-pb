// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi

import (
	"crypto/rand"
	"errors"
)

// Sentinel errors; every returned error wraps one, so callers use errors.Is.
var (
	ErrNotFound          = errors.New("not found")
	ErrInvalid           = errors.New("invalid request")
	ErrConcurrentWrite   = errors.New("another write to this policy is in progress")
	ErrSectionNotEmpty   = errors.New("section still has rules")
	ErrPositionTaken     = errors.New("position already taken")
	ErrExtensionDisabled = errors.New("extension not enabled")
	ErrWrongOrdering     = errors.New("operation does not match the policy's ordering mode")
)

// MaxMoves is the real API's cap on one atomic batch.
const MaxMoves = 100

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

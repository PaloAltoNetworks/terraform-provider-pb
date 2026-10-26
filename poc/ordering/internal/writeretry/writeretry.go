// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package writeretry retries writes the API rejected because another write to
// the same policy was in progress. The options that spread one policy over
// many resources (B and C) need it: Terraform applies those resources in
// parallel. Each rejected attempt is still recorded in the call log, which is
// how the cost of this is measured.
package writeretry

import (
	"errors"
	"math/rand/v2"
	"time"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

const (
	maxAttempts  = 30
	firstBackoff = 20 * time.Millisecond
	maxBackoff   = 400 * time.Millisecond
)

// Do runs fn, retrying it with jittered backoff while the API rejects it as a
// concurrent write.
func Do(fn func() error) error {
	delay := firstBackoff
	for attempt := 1; ; attempt++ {
		err := fn()
		if !errors.Is(err, mockapi.ErrConcurrentWrite) || attempt == maxAttempts {
			return err
		}
		// Jittered, so writers that collided do not collide again in step.
		time.Sleep(delay + rand.N(delay))
		delay = min(delay*2, maxBackoff)
	}
}

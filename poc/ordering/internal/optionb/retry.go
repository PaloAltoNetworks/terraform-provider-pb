// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optionb

import (
	"errors"
	"math/rand/v2"
	"time"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// Option B spreads one policy over many resources, and Terraform applies them
// in parallel. The API rejects a write while another write to the same policy
// is in progress, so every write here goes through retry. Each rejected
// attempt is still recorded in the call log, which is how the cost of this is
// measured.

const (
	maxAttempts  = 30
	firstBackoff = 20 * time.Millisecond
	maxBackoff   = 400 * time.Millisecond
)

func retry(fn func() error) error {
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

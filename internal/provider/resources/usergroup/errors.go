// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"fmt"
	"strings"
)

// explain adds the likely cause to the two API errors that name an internal
// step and not the attribute at fault. Anything else passes through unchanged.
func explain(err error) error {
	switch msg := err.Error(); {
	case strings.Contains(msg, "failed to create local group"):
		return fmt.Errorf("%w\n\nThe name is most likely already used by another group, and group names must be unique. Choose a different name, or import the existing group", err)
	case strings.Contains(msg, "failed to findExistentUsers"):
		return fmt.Errorf("%w\n\nAt least one id in user_ids is not a user in this tenant. Check each id against the Users list", err)
	}
	return err
}

// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"fmt"
	"regexp"
	"strings"
)

var tenantLimit = regexp.MustCompile(`exceeds maximum (\d+)`)

// explain adds the likely cause to API errors that do not name the attribute at fault. Anything else passes through unchanged.
func explain(err error) error {
	switch msg := err.Error(); {
	case strings.Contains(msg, "group name already exists"):
		return fmt.Errorf("%w\n\nDevice group names are unique, ignoring letter case. Choose a different name, or import the existing group with terraform import", err)
	case tenantLimit.MatchString(msg):
		return fmt.Errorf("%w\n\nA tenant can have at most %s device groups. Delete groups you no longer use", err, tenantLimit.FindStringSubmatch(msg)[1])
	case strings.Contains(msg, "failed to delete device group"):
		return fmt.Errorf("%w\n\nThe most likely cause is that a policy rule still uses this device group. Remove it from every rule, then delete it", err)
	}
	return err
}

// explainUpdate covers the update 400, which says only "failed to update device group". With the plan-time checks in place, a rename is its likely cause.
func explainUpdate(err error, from, to string) error {
	if !strings.Contains(err.Error(), "failed to update device group") || from == to {
		return err
	}
	if strings.EqualFold(from, to) {
		return fmt.Errorf("%w\n\nThe API rejects a rename that only changes letter case. Rename the group to a different name first, apply, then rename it to %q", err, to)
	}
	return fmt.Errorf("%w\n\nThe most likely cause is that another device group already uses the name %q (names are unique, ignoring letter case). Choose a different name", err, to)
}

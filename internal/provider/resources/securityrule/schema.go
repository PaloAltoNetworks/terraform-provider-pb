// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
func Schema(ctx context.Context) schema.Schema {
	s := gen.SecurityRuleResourceSchema(ctx)

	// TODO: core.Optional for the other attributes that must be clearable.

	// Under byDeviceType a null limit means "no limit for this device type".
	// With Computed, removing the line keeps the old value in state, plans no
	// change, and the limit stays on the server.
	core.Optional(&s,
		"controls.concurrent_number_of_devices.max_desktop_devices",
		"controls.concurrent_number_of_devices.max_mobile_devices",
	)

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	return s
}

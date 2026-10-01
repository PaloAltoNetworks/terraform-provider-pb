// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
func Schema(ctx context.Context) schema.Schema {
	s := gen.AccessAndDataRuleResourceSchema(ctx)

	// The server never fills these in, so Computed would mean they can never be
	// cleared. What it does fill in keeps Computed — see schema_test.go.
	core.Optional(&s,
		"description",
		"authentication_state",
		"applications.tenant_conditions",
		"access.address_bar_label",
		"access.authentication_duration_minutes",
		"access.custom_dialog_text",
		"access.custom_label",
		"access.enforce_redirect",
		"access.enforce_redirect_dialog_text",
		"access.open_in_prisma_browser",
		"access.webpage_frame",
	)

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	return s
}

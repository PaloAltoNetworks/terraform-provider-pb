// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
func Schema(ctx context.Context) schema.Schema {
	s := gen.CustomizationRuleResourceSchema(ctx)

	// Each of these is set by the handler only when a value is stored, and no
	// default is applied on write — so an omitted one is absent from the
	// response every time. Computed would claim otherwise and leave the plan
	// holding an unknown nothing ever resolves. Read out of the cloud-apps
	// ToDTO for each control:
	//
	//	theme_color.go    if dbo.Color != "" { out.Color.SetTo(...) }
	//	brand_color.go    if dbo.Color != "" { out.Color = ... }
	//	new_tab_page.go   if dbo.URL != ""   { out.CustomUrl.SetTo(...) }
	core.Optional(&s,
		"controls.theme_color.color",
		"controls.brand_color.color",
		"controls.new_tab_page.custom_url",
	)

	// Each of these would not match the configuration after apply: the API
	// stores them as unset or trimmed, and state reads an empty description as
	// null. Measured on staging.
	core.RejectEmpty(&s,
		"description",
		"controls.custom_texts.overrides.title",
		"controls.custom_texts.overrides.description",
	)
	core.RejectFalse(&s, "controls.internal_network_detection.agent_detection")
	core.RejectUntrimmed(&s,
		"controls.managed_shortcuts.shortcuts.name",
		"controls.sidebar.shortcuts.name",
	)

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	return s
}

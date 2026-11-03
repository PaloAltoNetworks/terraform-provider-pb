// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"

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

	// The spec says at least one rule, but the API accepts and returns [] and the
	// baseline rule carries it, so importing that rule would fail its own validator.
	controls, _ := s.Attributes["controls"].(schema.SingleNestedAttribute)
	requestDesktopMobileSite, _ := controls.Attributes["request_desktop_mobile_site"].(schema.SingleNestedAttribute)
	rules, _ := requestDesktopMobileSite.Attributes["rules"].(schema.ListNestedAttribute)
	rules.Validators = []validator.List{listvalidator.SizeAtMost(1000)}
	requestDesktopMobileSite.Attributes["rules"] = rules

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	return s
}

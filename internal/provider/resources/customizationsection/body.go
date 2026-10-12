// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_section"
)

// BodyFromPlan converts the planned Customization Section into the request payload.
//
// Read the plan, not the config: it carries schema defaults and plan-modifier
// results. An unconfigured attribute is unknown, not null, and must be omitted —
// core.OptionalString and friends do that.
//
// TODO:
//
//	body.Name = plan.Name.ValueString()
//	body.Description = core.OptionalString(plan.Description)
func BodyFromPlan(ctx context.Context, plan gen.CustomizationSectionModel, diags *diag.Diagnostics) Body {
	var body Body

	return body
}

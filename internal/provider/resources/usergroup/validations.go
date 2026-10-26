// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

// ModifyPlan rejects a rename, the one change the API cannot perform. It needs
// the prior state, so it cannot be a ValidateConfig rule. There is no
// ConfigValidators: nothing in the configuration alone is invalid, because an
// omitted user_ids is a legitimate empty group.
func (r *Resource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Nothing to compare against on create, and nothing to check on destroy.
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}

	var plan, state gen.UserGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	validateName(plan, state, &resp.Diagnostics)
}

// validateName skips an unknown name; Terraform plans again at apply with the resolved value.
func validateName(plan, state gen.UserGroupModel, diags *diag.Diagnostics) {
	if plan.Name.IsUnknown() || plan.Name.ValueString() == state.Name.ValueString() {
		return
	}
	diags.AddAttributeError(path.Root("name"),
		"User group name cannot be changed",
		"The API ignores name on update, so a rename would apply and change nothing. "+
			"The group is named \""+state.Name.ValueString()+"\" (it may have been renamed outside Terraform). "+
			"Set name to that, or destroy the group and create a new one.")
}

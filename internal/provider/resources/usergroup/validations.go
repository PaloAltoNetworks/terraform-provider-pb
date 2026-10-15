// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

// ModifyPlan rejects the two changes the API cannot perform, which both need
// the prior state and so cannot be ValidateConfig rules. There is no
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

	validateChange(ctx, plan, state, &resp.Diagnostics)
}

// validateChange skips an unknown value, which is an interpolation that will
// resolve at apply and may well be valid.
func validateChange(ctx context.Context, plan, state gen.UserGroupModel, diags *diag.Diagnostics) {
	validateName(plan, state, diags)

	if plan.UserIds.IsUnknown() || hasUnknownElement(plan.UserIds) {
		return
	}
	planned := memberIDs(ctx, plan.UserIds, diags)
	current := memberIDs(ctx, state.UserIds, diags)
	if len(current) > 0 && len(planned) == 0 {
		detail := "The API rejects removing the last member (\"group cannot be without users\"). " +
			"Keep at least one id in user_ids, or delete the group."
		if plan.UserIds.IsNull() {
			detail = "user_ids is not set, but the group has members, possibly added outside Terraform. " +
				"List them in user_ids; the API rejects a group with no members."
		}
		diags.AddAttributeError(path.Root("user_ids"), "User group cannot be emptied", detail)
	}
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

// hasUnknownElement is true for a known set with an unknown member, such as
// user_ids = [pb_user.x.id], which cannot be decoded into plain strings yet.
func hasUnknownElement(set types.Set) bool {
	return slices.ContainsFunc(set.Elements(), func(v attr.Value) bool { return v.IsUnknown() })
}

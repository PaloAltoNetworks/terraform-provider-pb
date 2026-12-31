// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_user_group"
)

// BodyFromPlan converts the planned User Group into the create payload.
//
// An omitted user_ids is an empty group, and the API requires the field, so it
// is sent as [] rather than left out.
func BodyFromPlan(ctx context.Context, plan gen.UserGroupModel, diags *diag.Diagnostics) Body {
	return Body{Name: plan.Name.ValueString(), UserIds: memberIDs(ctx, plan.UserIds, diags)}
}

// UpdateBodyFromPlan is the PUT payload that takes the group from current to
// plan: the new name if it changed, an add for each new member, then a remove
// for each dropped one. Adds go first so the sole member can be swapped in a
// single request. An empty body means nothing changed, and the caller must then
// skip the PUT because the API answers it with a 400.
func UpdateBodyFromPlan(ctx context.Context, plan, current gen.UserGroupModel, diags *diag.Diagnostics) UpdateBody {
	var body UpdateBody
	if !plan.Name.IsUnknown() && plan.Name.ValueString() != current.Name.ValueString() {
		body.Name = plan.Name.ValueStringPointer()
	}
	if plan.UserIds.IsUnknown() {
		return body
	}

	want := memberIDs(ctx, plan.UserIds, diags)
	have := memberIDs(ctx, current.UserIds, diags)

	for _, id := range want {
		if !slices.Contains(have, id) {
			body.Users = append(body.Users, MemberChange{UserId: id, Action: ActionAdd})
		}
	}
	for _, id := range have {
		if !slices.Contains(want, id) {
			body.Users = append(body.Users, MemberChange{UserId: id, Action: ActionRemove})
		}
	}
	return body
}

// memberIDs is never nil, so it encodes as [] and not null. Null and unknown
// both read as an empty group.
func memberIDs(ctx context.Context, set types.Set, diags *diag.Diagnostics) []string {
	if set.IsNull() || set.IsUnknown() {
		return []string{}
	}
	return core.StringsFromSet(ctx, set, diags)
}

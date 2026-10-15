// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

// BodyFromPlan converts the planned User Group into the create payload.
//
// An omitted user_ids is an empty group, and the API requires the field, so it
// is sent as [] rather than left out. Members are sorted to keep the payload
// stable.
func BodyFromPlan(ctx context.Context, plan gen.UserGroupModel, diags *diag.Diagnostics) Body {
	ids := memberIDs(ctx, plan.UserIds, diags)
	slices.Sort(ids)

	return Body{Name: plan.Name.ValueString(), UserIds: ids}
}

// UpdateBodyFromPlan is the PUT payload that takes the group from current to
// plan: an add for each new member, then a remove for each dropped one. Adds go
// first so the sole member can be swapped in a single request. An empty Users
// means nothing changed, and the caller must then skip the PUT because the API
// answers an empty list with a 400.
func UpdateBodyFromPlan(ctx context.Context, plan, current gen.UserGroupModel, diags *diag.Diagnostics) UpdateBody {
	body := UpdateBody{Users: []MemberChange{}}
	if plan.UserIds.IsUnknown() {
		return body
	}

	want := memberIDs(ctx, plan.UserIds, diags)
	have := memberIDs(ctx, current.UserIds, diags)
	slices.Sort(want)
	slices.Sort(have)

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

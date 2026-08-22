// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

// userGroupAPIResponse is the user-group wire response. Endpoints populate
// different subsets: the GET returns {id, name}, create/update return
// {id, userGroupId}. Absent fields decode to nil.
type userGroupAPIResponse struct {
	Id          *string `json:"id"`
	Name        *string `json:"name"`
	UserGroupId *string `json:"userGroupId"`
}

// stateFromAPI overlays the API response onto m (the plan on create/update, prior
// state on read). Only fields the API actually echoes are overwritten — name is
// already known in the plan, so silently nulling it when an endpoint omits it
// would trip "provider produced inconsistent result after apply".
func (r *userGroupResource) stateFromAPI(m gen.UserGroupModel, data userGroupAPIResponse) *gen.UserGroupModel {
	m.Id = types.StringPointerValue(data.Id)
	if data.Name != nil {
		m.Name = types.StringValue(*data.Name)
	}
	m.UserGroupId = types.StringPointerValue(data.UserGroupId)
	if m.UserGroupId.IsNull() {
		m.UserGroupId = m.Id // create/GET echo only one of the two
	}
	return &m
}

// mergeMembers reconciles membership read from the API against prior state.
//
// user_ids is a Terraform list, which is ordered, but group membership is not and
// the API returns it in its own order. When the two describe the same set the
// prior ordering is kept, so an unchanged group does not show a reordering diff on
// every plan. When they differ the API wins — that is real drift.
func mergeMembers(ctx context.Context, prior types.List, apiIDs []string, diags *diag.Diagnostics) types.List {
	if !prior.IsNull() && !prior.IsUnknown() {
		var priorIDs []string
		diags.Append(prior.ElementsAs(ctx, &priorIDs, false)...)
		if !diags.HasError() && sameSet(priorIDs, apiIDs) {
			return prior
		}
	}
	if apiIDs == nil {
		return types.ListNull(types.StringType)
	}
	elems := make([]attr.Value, 0, len(apiIDs))
	for _, id := range apiIDs {
		elems = append(elems, types.StringValue(id))
	}
	v, d := types.ListValue(types.StringType, elems)
	diags.Append(d...)
	return v
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, v := range a {
		seen[v]++
	}
	for _, v := range b {
		seen[v]--
		if seen[v] < 0 {
			return false
		}
	}
	return true
}

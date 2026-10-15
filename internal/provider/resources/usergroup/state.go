// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

// StateFromAPI folds a response into current — whatever Terraform already holds
// for this resource, which is the plan on create and update and the prior state
// on read. An attribute the response does not carry survives by not being
// assigned; one the API owns must be assigned unconditionally, or drift goes
// unnoticed.
//
// An empty group reads back as null when user_ids was omitted and as an empty
// set when it was configured as [], because the schema has no default and
// Terraform rejects a state that differs from the plan.
func StateFromAPI(ctx context.Context, api Response, current gen.UserGroupModel, diags *diag.Diagnostics) gen.UserGroupModel {
	m := current

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)

	if len(api.UserIds) == 0 && (current.UserIds.IsNull() || current.UserIds.IsUnknown()) {
		m.UserIds = types.SetNull(types.StringType)
		return m
	}
	members := api.UserIds
	if members == nil {
		members = []string{} // a nil slice reflects to null, not to an empty set
	}
	ids, d := types.SetValueFrom(ctx, types.StringType, members)
	diags.Append(d...)
	m.UserIds = ids

	return m
}

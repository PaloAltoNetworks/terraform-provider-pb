// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_user_group"
)

// StateFromAPI folds a response into current — whatever Terraform already holds
// for this resource, which is the plan on create and update and the prior state
// on read. An attribute the response does not carry survives by not being
// assigned; one the API owns must be assigned unconditionally, or drift goes
// unnoticed.
//
// user_ids defaults to an empty set, so an empty group always reads back as one.
func StateFromAPI(ctx context.Context, api Response, current gen.UserGroupModel, diags *diag.Diagnostics) gen.UserGroupModel {
	m := current

	ids := memberSet(ctx, api, diags)

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)
	m.UserIds = ids

	return m
}

// memberSet is shared by the resource and the data source so both report the same
// user_ids for a group.
func memberSet(ctx context.Context, api Response, diags *diag.Diagnostics) types.Set {
	members := api.UserIds
	if members == nil {
		members = []string{} // a nil slice reflects to null, not to an empty set
	}
	ids, d := types.SetValueFrom(ctx, types.StringType, members)
	diags.Append(d...)
	return ids
}

// DataSourceModel is the data source's state. The generated model has no members
// because the group GET carries none, so user_ids is added here and in Schema.
type DataSourceModel struct {
	Id      types.String `tfsdk:"id"`
	Name    types.String `tfsdk:"name"`
	UserIds types.Set    `tfsdk:"user_ids"`
}

// DataSourceStateFromAPI builds the data source's state. Separate from the
// resource's because the model is a different type, and there is nothing to fold into.
func DataSourceStateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) DataSourceModel {
	return DataSourceModel{
		Id:      types.StringValue(api.Id),
		Name:    types.StringValue(api.Name),
		UserIds: memberSet(ctx, api, diags),
	}
}

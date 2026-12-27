// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package user

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// DataSourceModel is the data source's state. It is written by hand because device_ids and user_groups are sets here, where the generated model has lists.
type DataSourceModel struct {
	Id                types.String `tfsdk:"id"`
	Email             types.String `tfsdk:"email"`
	Name              types.String `tfsdk:"name"`
	Status            types.String `tfsdk:"status"`
	ExternalId        types.String `tfsdk:"external_id"`
	ProfilePictureUrl types.String `tfsdk:"profile_picture_url"`
	DeviceIds         types.Set    `tfsdk:"device_ids"`
	UserGroups        types.Set    `tfsdk:"user_groups"`
}

var userGroupType = types.ObjectType{AttrTypes: map[string]attr.Type{
	"id":   types.StringType,
	"name": types.StringType,
}}

func DataSourceStateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) DataSourceModel {
	// The server always sends both arrays; a missing one still reads as empty rather than null.
	deviceIds := api.DeviceIds
	if deviceIds == nil {
		deviceIds = []string{}
	}
	userGroups := api.UserGroups
	if userGroups == nil {
		userGroups = []UserGroup{}
	}

	deviceSet, d := types.SetValueFrom(ctx, types.StringType, deviceIds)
	diags.Append(d...)
	groupSet, d := types.SetValueFrom(ctx, userGroupType, userGroups)
	diags.Append(d...)

	return DataSourceModel{
		Id:                types.StringValue(api.Id),
		Email:             types.StringValue(api.Email),
		Name:              types.StringValue(api.Name),
		Status:            types.StringValue(api.Status),
		ExternalId:        types.StringValue(api.ExternalId),
		ProfilePictureUrl: types.StringValue(api.ProfilePictureURL),
		DeviceIds:         deviceSet,
		UserGroups:        groupSet,
	}
}

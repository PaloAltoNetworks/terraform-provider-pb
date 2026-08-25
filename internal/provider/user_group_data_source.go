// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_user_group"
)

var (
	_ datasource.DataSource              = &userGroupDataSource{}
	_ datasource.DataSourceWithConfigure = &userGroupDataSource{}
)

func NewUserGroupDataSource() datasource.DataSource {
	return &userGroupDataSource{}
}

type userGroupDataSource struct {
	client userGroupClient
}

func (d *userGroupDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user_group"
}

func (d *userGroupDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = gen.UserGroupDataSourceSchema(ctx)
}

func (d *userGroupDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return // provider not yet configured
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected *client.Client, got: %T.", req.ProviderData),
		)
		return
	}
	d.client = userGroupClient{http: c}
}

// Read looks a group up by id.
//
// Membership is deliberately absent: the group endpoint does not return it, and
// the only endpoint that does — GET /v1/users?groupId= — cannot see the draft
// configuration version a group lives in. See KNOWN_ISSUES #4. So this data
// source cannot answer "who is in this group", and the schema has no attribute
// pretending otherwise.
func (d *userGroupDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config gen.UserGroupModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := config.Id.ValueString()
	api, err := d.client.GetUserGroup(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		// Naming something that does not exist is an error, not an empty result.
		resp.Diagnostics.AddError(
			"User Group not found",
			fmt.Sprintf("no user group with id %q", id),
		)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading User Group",
			fmt.Sprintf("reading User Group (%s): %s", id, err),
		)
		return
	}

	state := gen.UserGroupModel{
		Id:          types.StringPointerValue(api.Id),
		Name:        types.StringPointerValue(api.Name),
		CreatedAt:   types.StringPointerValue(api.CreatedAt),
		LastUpdated: types.StringPointerValue(api.LastUpdated),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

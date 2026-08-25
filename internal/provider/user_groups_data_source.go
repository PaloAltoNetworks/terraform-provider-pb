// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_user_groups"
)

var (
	_ datasource.DataSource              = &userGroupsDataSource{}
	_ datasource.DataSourceWithConfigure = &userGroupsDataSource{}
)

func NewUserGroupsDataSource() datasource.DataSource {
	return &userGroupsDataSource{}
}

type userGroupsDataSource struct {
	client userGroupClient
}

func (d *userGroupsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user_groups"
}

func (d *userGroupsDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = gen.UserGroupsDataSourceSchema(ctx)
}

func (d *userGroupsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *userGroupsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config gen.UserGroupsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	groups, hasNextPage, cursor, err := d.client.ListUserGroups(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error listing User Groups", err.Error())
		return
	}

	elemType := gen.DataValue{}.Type(ctx)
	attrTypes := gen.DataValue{}.AttributeTypes(ctx)

	elems := make([]attr.Value, 0, len(groups))
	for _, g := range groups {
		// provider is on the list item but not the singular data source: the
		// generated schemas differ, so this is not shared with it.
		cv, cd := gen.NewDataValue(attrTypes, map[string]attr.Value{
			"id":           types.StringPointerValue(g.Id),
			"name":         types.StringPointerValue(g.Name),
			"created_at":   types.StringPointerValue(g.CreatedAt),
			"last_updated": types.StringPointerValue(g.LastUpdated),
			"provider":     types.StringPointerValue(g.Provider),
		})
		resp.Diagnostics.Append(cd...)
		elems = append(elems, cv)
	}
	list, d2 := types.ListValue(elemType, elems)
	resp.Diagnostics.Append(d2...)

	pageInfo, d3 := gen.NewPageInfoValue(gen.PageInfoValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"cursor":        types.StringValue(cursor),
		"has_next_page": types.BoolValue(hasNextPage),
	})
	resp.Diagnostics.Append(d3...)
	if resp.Diagnostics.HasError() {
		return
	}

	// include_total_count is carried because the endpoint accepts it. Every page
	// is walked regardless, so it changes nothing; echoed to keep it known.
	state := gen.UserGroupsModel{
		Data:              list,
		IncludeTotalCount: config.IncludeTotalCount,
		PageInfo:          pageInfo,
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

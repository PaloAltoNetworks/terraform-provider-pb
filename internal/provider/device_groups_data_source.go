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
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_device_groups"
)

var (
	_ datasource.DataSource              = &deviceGroupsDataSource{}
	_ datasource.DataSourceWithConfigure = &deviceGroupsDataSource{}
)

func NewDeviceGroupsDataSource() datasource.DataSource {
	return &deviceGroupsDataSource{}
}

type deviceGroupsDataSource struct {
	client deviceGroupClient
}

func (d *deviceGroupsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_device_groups"
}

func (d *deviceGroupsDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = gen.DeviceGroupsDataSourceSchema(ctx)
}

func (d *deviceGroupsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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
	d.client = deviceGroupClient{http: c}
}

func (d *deviceGroupsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config gen.DeviceGroupsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	groups, hasNextPage, cursor, err := d.client.ListDeviceGroups(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error listing Device Groups", err.Error())
		return
	}

	// The element type is the generated DataValue; its attribute names match the
	// singular data source, so one conversion serves both.
	elemType := gen.DataValue{}.Type(ctx)
	attrTypes := gen.DataValue{}.AttributeTypes(ctx)

	elems := make([]attr.Value, 0, len(groups))
	for _, g := range groups {
		cv, cd := gen.NewDataValue(attrTypes, map[string]attr.Value{
			"attributes": deviceGroupAttributesToState(ctx, g.Attributes, childTypes(attrTypes, "attributes"), &resp.Diagnostics),
			"devices":    stringsToState(g.Devices, &resp.Diagnostics),
			"id":         types.StringValue(g.Id),
			"name":       types.StringValue(g.Name),
			"platform":   types.StringValue(g.Platform),
			"created_at": types.StringValue(g.CreatedAt),
			"created_by": types.StringValue(g.CreatedBy),
			"updated_at": types.StringValue(g.UpdatedAt),
			"updated_by": types.StringValue(g.UpdatedBy),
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

	// include_total_count is an input the schema carries because the endpoint
	// accepts it. Every page is walked regardless, so it changes nothing about
	// what comes back; it is echoed so the value stays known.
	state := gen.DeviceGroupsModel{
		Data:              list,
		IncludeTotalCount: config.IncludeTotalCount,
		PageInfo:          pageInfo,
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

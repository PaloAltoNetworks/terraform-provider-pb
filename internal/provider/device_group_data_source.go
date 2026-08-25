// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_device_group"
)

var (
	_ datasource.DataSource              = &deviceGroupDataSource{}
	_ datasource.DataSourceWithConfigure = &deviceGroupDataSource{}
)

func NewDeviceGroupDataSource() datasource.DataSource {
	return &deviceGroupDataSource{}
}

type deviceGroupDataSource struct {
	client deviceGroupClient
}

func (d *deviceGroupDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_device_group"
}

func (d *deviceGroupDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = gen.DeviceGroupDataSourceSchema(ctx)
}

func (d *deviceGroupDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *deviceGroupDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config gen.DeviceGroupModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := config.Id.ValueString()
	api, err := d.client.GetDeviceGroup(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		// A data source that cannot find its subject is an error, not an empty
		// result: the configuration named something that does not exist.
		resp.Diagnostics.AddError(
			"Device Group not found",
			fmt.Sprintf("no device group with id %q", id),
		)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Device Group",
			fmt.Sprintf("reading Device Group (%s): %s", id, err),
		)
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, deviceGroupDataStateFromAPI(ctx, api, &resp.Diagnostics))...)
}

// deviceGroupDataStateFromAPI maps a device group onto the data source model.
// Unlike the resource, this exposes the audit fields, which the resource ignores.
func deviceGroupDataStateFromAPI(ctx context.Context, api deviceGroupAPIResponse, diags *diag.Diagnostics) gen.DeviceGroupModel {
	return gen.DeviceGroupModel{
		Attributes: dsDeviceGroupAttributesValue(ctx, api.Attributes, diags),
		Devices:    stringsToState(api.Devices, diags),
		Id:         types.StringValue(api.Id),
		Name:       types.StringValue(api.Name),
		Platform:   types.StringValue(api.Platform),
		CreatedAt:  types.StringValue(api.CreatedAt),
		CreatedBy:  types.StringValue(api.CreatedBy),
		UpdatedAt:  types.StringValue(api.UpdatedAt),
		UpdatedBy:  types.StringValue(api.UpdatedBy),
	}
}

// dsDeviceGroupAttributesValue wraps the shared conversion in this data source's
// generated type.
func dsDeviceGroupAttributesValue(ctx context.Context, b *deviceGroupAttributesBody, diags *diag.Diagnostics) gen.AttributesValue {
	attrTypes := gen.AttributesValue{}.AttributeTypes(ctx)
	if b == nil {
		return gen.NewAttributesValueNull()
	}
	obj := deviceGroupAttributesToState(ctx, b, attrTypes, diags)
	v, d := gen.NewAttributesValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return v
}

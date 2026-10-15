// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_device_group"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// This data source lives with the resource because it reads the same endpoint; a listing would get its own package under internal/provider/datasources.

var (
	_ datasource.DataSource              = (*DataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*DataSource)(nil)
)

func NewDataSource() datasource.DataSource { return &DataSource{} }

type DataSource struct {
	client API
}

func (d *DataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_device_group"
}

// The generated schema is used as is: every attribute but id is Computed, so the plan-time problems the resource schema corrects cannot arise.
func (d *DataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dsgen.DeviceGroupDataSourceSchema(ctx)
}

func (d *DataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c, ok := core.HTTPClient[*client.Client](req.ProviderData, &resp.Diagnostics)
	if !ok {
		return
	}
	d.client = API{http: c}
}

func (d *DataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config dsgen.DeviceGroupModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := config.Id.ValueString()
	api, err := d.client.Read(ctx, id)
	// A missing group is an error, not an empty result, because the configuration depends on it.
	if errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError(Label+" not found", fmt.Sprintf("no %s with id %q", Label, id))
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, id, err)
		return
	}

	state := DataSourceStateFromAPI(ctx, api, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

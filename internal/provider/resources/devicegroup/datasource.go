// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/datasource_device_group"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

// This data source lives with the resource because it reads the same endpoint; a listing would get its own package under internal/provider/datasources.

var (
	_ datasource.DataSource                     = (*DataSource)(nil)
	_ datasource.DataSourceWithConfigure        = (*DataSource)(nil)
	_ datasource.DataSourceWithConfigValidators = (*DataSource)(nil)
)

func NewDataSource() datasource.DataSource { return &DataSource{} }

type DataSource struct {
	client API
}

func (d *DataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_device_group"
}

// The generated schema makes id the only input; name becomes a second lookup key. Everything else is Computed, so the plan-time problems the resource schema corrects cannot arise.
func (d *DataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	s := dsgen.DeviceGroupDataSourceSchema(ctx)
	s.Attributes["id"] = schema.StringAttribute{
		Optional:            true,
		Computed:            true,
		Description:         "Device Group ID. Set exactly one of id and name.",
		MarkdownDescription: "Device Group ID. Set exactly one of `id` and `name`.",
	}
	s.Attributes["name"] = schema.StringAttribute{
		Optional:            true,
		Computed:            true,
		Description:         "Device group name. Set exactly one of id and name. The name must match exactly, including case.",
		MarkdownDescription: "Device group name. Set exactly one of `id` and `name`. The name must match exactly, including case.",
	}
	resp.Schema = s
}

func (d *DataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{
		datasourcevalidator.ExactlyOneOf(path.MatchRoot("id"), path.MatchRoot("name")),
	}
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
	if !config.Name.IsNull() {
		id = d.idByName(ctx, config.Name.ValueString(), &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
	}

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

// idByName resolves a name to the one group that carries it. No match and several matches are both errors, because the configuration depends on exactly one group.
func (d *DataSource) idByName(ctx context.Context, name string, diags *diag.Diagnostics) string {
	ids, err := d.client.IDsByName(ctx, name)
	if err != nil {
		core.Failed(diags, "listing", Label, "", err)
		return ""
	}
	switch len(ids) {
	case 0:
		diags.AddError(Label+" not found", fmt.Sprintf("no %s named %q", Label, name))
	case 1:
		return ids[0]
	default:
		diags.AddError("Several "+Label+"s match", fmt.Sprintf("%d %ss are named %q: %s. Set id instead of name to pick one.", len(ids), Label, name, strings.Join(ids, ", ")))
	}
	return ""
}

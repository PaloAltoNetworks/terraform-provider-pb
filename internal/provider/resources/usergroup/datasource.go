// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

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
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/datasource_user_group"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

// This data source lives with the resource because it reads the same endpoint.
// A listing reads a different one and gets its own package under
// internal/provider/datasources.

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
	resp.TypeName = req.ProviderTypeName + "_user_group"
}

// The generated schema has no members because the group GET carries none, so
// user_ids is added by hand, and it makes id the only input, so name becomes a
// second lookup key. A data source has no plan, so nothing else needs correcting.
func (d *DataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	s := dsgen.UserGroupDataSourceSchema(ctx)
	s.Attributes["id"] = schema.StringAttribute{
		Optional:            true,
		Computed:            true,
		Description:         "The ID of the user group to retrieve. Set exactly one of id and name.",
		MarkdownDescription: "The ID of the user group to retrieve. Set exactly one of `id` and `name`.",
	}
	s.Attributes["name"] = schema.StringAttribute{
		Optional:            true,
		Computed:            true,
		Description:         "Name of the user group. Set exactly one of id and name. The name must match exactly, including case, and belong to one group only: groups synced from SSO can share a name.",
		MarkdownDescription: "Name of the user group. Set exactly one of `id` and `name`. The name must match exactly, including case, and belong to one group only: groups synced from SSO can share a name.",
	}
	s.Attributes["user_ids"] = schema.SetAttribute{
		ElementType:         types.StringType,
		Computed:            true,
		Description:         "IDs of the users in the group",
		MarkdownDescription: "IDs of the users in the group",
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
	var config DataSourceModel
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
	// A missing object is an error here, not an empty result: the configuration
	// names something it depends on.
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

// idByName resolves a name to the one group that carries it. No match and
// several matches are both errors, because the configuration depends on exactly
// one group.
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

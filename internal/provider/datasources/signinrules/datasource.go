// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package signinrules implements pb_sign_in_rules, the plural data source.
//
// It is its own package because it reads a different endpoint from the
// resource: GET /v1/policy/sign-in returns the whole ordered policy as
// paginated summary rows, not full rules. A row carries position,
// evaluation_order and type_, and carries neither scope nor action — a
// configuration needing those reads pb_sign_in_rule by id.
package signinrules

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_sign_in_rules"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

const label = "Sign-In Rules"

var (
	_ datasource.DataSource              = (*DataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*DataSource)(nil)
)

func NewDataSource() datasource.DataSource { return &DataSource{} }

type DataSource struct {
	client shared.ListClient
}

func (d *DataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sign_in_rules"
}

func (d *DataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = gen.SignInRulesDataSourceSchema(ctx)
}

func (d *DataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c, ok := core.HTTPClient[*client.Client](req.ProviderData, &resp.Diagnostics)
	if !ok {
		return
	}
	d.client = shared.ListClient{HTTP: c, Base: shared.SignInPath}
}

// Read filters server-side rather than in HCL, which keeps a large policy cheap
// to query. Pagination is walked inside shared.ListClient: returning only the
// first page would silently omit the rest, and HCL cannot ask for the next one.
func (d *DataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config gen.SignInRulesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	filters := shared.Filters{
		Name:                    config.Name.ValueString(),
		Ids:                     core.StringsFrom(ctx, config.Id, &resp.Diagnostics),
		Modes:                   core.StringsFrom(ctx, config.Mode, &resp.Diagnostics),
		Users:                   core.StringsFrom(ctx, config.User, &resp.Diagnostics),
		UserEmails:              core.StringsFrom(ctx, config.UserEmail, &resp.Diagnostics),
		UserGroups:              core.StringsFrom(ctx, config.UserGroup, &resp.Diagnostics),
		DeviceGroups:            core.StringsFrom(ctx, config.DeviceGroup, &resp.Diagnostics),
		UserExplicitOnly:        core.OptionalBool(config.UserExplicitOnly),
		DeviceGroupExplicitOnly: core.OptionalBool(config.DeviceGroupExplicitOnly),
		IncludeTotalCount:       core.OptionalBool(config.IncludeTotalCount),
	}
	if resp.Diagnostics.HasError() {
		return
	}

	query := filters.Query()
	// action is this family's own filter; the shared set does not carry it.
	shared.AddListParam(ctx, query, "action", config.Action, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	rules, page, err := d.client.ListRules(ctx, query)
	if err != nil {
		core.Failed(&resp.Diagnostics, "listing", label, "", err)
		return
	}

	rowTypes := gen.DataValue{}.AttributeTypes(ctx)
	rows := make([]attr.Value, 0, len(rules))
	for _, r := range rules {
		row, d := gen.NewDataValue(rowTypes, shared.RowToState(r, rowTypes, &resp.Diagnostics))
		resp.Diagnostics.Append(d...)
		rows = append(rows, row)
	}
	list, d2 := types.ListValue(gen.DataValue{}.Type(ctx), rows)
	resp.Diagnostics.Append(d2...)

	pageInfo, d3 := gen.NewPageInfoValue(gen.PageInfoValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"cursor":        types.StringValue(page.Cursor),
		"has_next_page": types.BoolValue(page.HasNextPage),
		// Counts policy items, so it includes sections and will exceed len(data).
		"total_count": core.Int64OrNull(page.TotalCount),
	})
	resp.Diagnostics.Append(d3...)
	if resp.Diagnostics.HasError() {
		return
	}

	config.Data = list
	config.PageInfo = pageInfo
	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}

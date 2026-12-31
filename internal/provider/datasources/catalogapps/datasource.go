// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package catalogapps implements pb_catalog_apps, the plural data source.
//
// The catalog holds tens of thousands of applications, so name is required: every
// read is a server-side search and the full catalog can never be fetched.
package catalogapps

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_catalog_apps"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

const label = "catalog applications"

var (
	_ datasource.DataSource              = (*DataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*DataSource)(nil)
)

func NewDataSource() datasource.DataSource { return &DataSource{} }

type DataSource struct {
	client API
}

func (d *DataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_catalog_apps"
}

// The generated schema makes name an optional filter. Here it is required, so a
// read can never walk the whole catalog.
func (d *DataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	s := dsgen.CatalogAppsDataSourceSchema(ctx)

	name, ok := s.Attributes["name"].(schema.StringAttribute)
	if !ok {
		panic("generated catalog_apps schema: name is not a string attribute")
	}
	name.Required = true
	name.Optional = false
	name.Computed = false
	name.Description = "Text to search for in the display names of catalog applications. The server returns every application whose name contains it, ignoring case, so `Slack` also finds `Slack Scheduler`."
	name.MarkdownDescription = name.Description
	s.Attributes["name"] = name

	resp.Schema = s
}

func (d *DataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c, ok := core.HTTPClient[*client.Client](req.ProviderData, &resp.Diagnostics)
	if !ok {
		return
	}
	d.client = API{http: c}
}

// An empty result is an empty list, not an error: the practitioner's own filter
// decides whether nothing matching is a problem.
func (d *DataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config dsgen.CatalogAppsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	name := config.Name.ValueString()
	apps, err := d.client.Search(ctx, name)
	if err != nil {
		core.Failed(&resp.Diagnostics, "searching", label, name, err)
		return
	}

	var s datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &s)
	schemaType, ok := s.Schema.Type().(types.ObjectType)
	if !ok {
		resp.Diagnostics.AddError("Unexpected schema type", fmt.Sprintf("the %s schema type is %T, want an object", label, s.Schema.Type()))
		return
	}
	state := StateFromAPI(ctx, schemaType, name, apps, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

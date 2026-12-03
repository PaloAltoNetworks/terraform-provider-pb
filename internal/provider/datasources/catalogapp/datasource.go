// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package catalogapp implements pb_catalog_app.
//
// Catalog applications come from the Prisma Browser application catalog, so this
// is a data source with no resource. A practitioner looks one up by id, or by
// name to get the id a rule's applications block needs.
package catalogapp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_catalog_app"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

const label = "catalog application"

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
	resp.TypeName = req.ProviderTypeName + "_catalog_app"
}

// The generated schema makes id Required because the GET takes it. Either id or
// name finds the application, so both become Optional and Computed. catalog_name
// stays Computed: it is the catalog's lowercase slug, which the server cannot search.
func (d *DataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	s := dsgen.CatalogAppDataSourceSchema(ctx)

	id, ok := s.Attributes["id"].(schema.StringAttribute)
	if !ok {
		panic("generated catalog_app schema: id is not a string attribute")
	}
	id.Required = false
	id.Optional = true
	id.Computed = true
	s.Attributes["id"] = id

	name, ok := s.Attributes["name"].(schema.StringAttribute)
	if !ok {
		panic("generated catalog_app schema: name is not a string attribute")
	}
	name.Optional = true
	name.Description = "Display name of the application in the catalog, such as `Slack`, matched exactly and ignoring case. Set this or `id`."
	name.MarkdownDescription = name.Description
	s.Attributes["name"] = name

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
	var config dsgen.CatalogAppModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var app Application
	if !config.Id.IsNull() {
		app = d.readByID(ctx, config.Id.ValueString(), resp)
	} else {
		app = d.readByName(ctx, config.Name.ValueString(), resp)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	var s datasource.SchemaResponse
	d.Schema(ctx, datasource.SchemaRequest{}, &s)
	schemaType, ok := s.Schema.Type().(types.ObjectType)
	if !ok {
		resp.Diagnostics.AddError("Unexpected schema type", fmt.Sprintf("the %s schema type is %T, want an object", label, s.Schema.Type()))
		return
	}
	state := StateFromAPI(ctx, schemaType, app, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// A missing application is an error here, not an empty result: the configuration
// names something it depends on.
func (d *DataSource) readByID(ctx context.Context, id string, resp *datasource.ReadResponse) Application {
	app, err := d.client.Read(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Catalog application not found", fmt.Sprintf("no %s with id %q", label, id))
		return Application{}
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", label, id, err)
	}
	return app
}

func (d *DataSource) readByName(ctx context.Context, name string, resp *datasource.ReadResponse) Application {
	found, err := d.client.Search(ctx, name)
	if err != nil {
		core.Failed(&resp.Diagnostics, "searching", label, name, err)
		return Application{}
	}

	var matches []Application
	for _, a := range found {
		if strings.EqualFold(a.Name, name) {
			matches = append(matches, a)
		}
	}

	switch len(matches) {
	case 0:
		resp.Diagnostics.AddError("Catalog application not found",
			fmt.Sprintf("no %s is named %q; the name must match exactly, ignoring case", label, name))
		return Application{}
	case 1:
		return matches[0]
	}

	ids := make([]string, 0, len(matches))
	for _, a := range matches {
		ids = append(ids, a.Id)
	}
	resp.Diagnostics.AddError("More than one catalog application matches",
		fmt.Sprintf("%d %ss are named %q (ids: %s); look one up by id instead", len(matches), label, name, strings.Join(ids, ", ")))
	return Application{}
}

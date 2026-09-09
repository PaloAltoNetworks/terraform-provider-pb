// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

// Reader is the transport half of a singular data source: one call.
type Reader[Response any] interface {
	Read(ctx context.Context, id string) (Response, error)
}

// ItemDefinition is what a "fetch one by id" data source implements.
//
// Model is this data source's own generated model, which is a different Go type
// from the resource's even where the attributes are identical — the generator
// emits a package per data source. StateFromAPI is therefore separate from the
// resource's, and builds a whole model rather than folding into an existing one:
// a data source has no prior state and no plan, so an attribute the response
// omits is genuinely absent rather than merely unechoed.
type ItemDefinition[Model, Response any] interface {
	Meta() Meta
	Schema(ctx context.Context) schema.Schema
	API(*client.Client) Reader[Response]
	ID(Model) string
	StateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) Model
}

// NewItemDataSource turns an ItemDefinition into the constructor the provider
// registers.
func NewItemDataSource[Model, Response any](def ItemDefinition[Model, Response]) func() datasource.DataSource {
	return func() datasource.DataSource {
		return &itemEngine[Model, Response]{def: def}
	}
}

type itemEngine[Model, Response any] struct {
	def ItemDefinition[Model, Response]
	api Reader[Response]
}

var (
	_ datasource.DataSource              = (*itemEngine[any, any])(nil)
	_ datasource.DataSourceWithConfigure = (*itemEngine[any, any])(nil)
)

func (e *itemEngine[M, R]) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + e.def.Meta().Name
}

func (e *itemEngine[M, R]) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = e.def.Schema(ctx)
}

func (e *itemEngine[M, R]) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return // provider not yet configured
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected *client.Client, got: %T. This is a provider bug.", req.ProviderData),
		)
		return
	}
	e.api = e.def.API(c)
}

func (e *itemEngine[M, R]) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	label := e.def.Meta().Label

	var config M
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := e.def.ID(config)
	api, err := e.api.Read(ctx, id)
	// A missing resource is an error here, not a silent empty result: a data
	// source names something the configuration depends on.
	if errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError(
			label+" not found",
			fmt.Sprintf("no %s with id %q", label, id),
		)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading "+label,
			fmt.Sprintf("reading %s (%s): %s", label, id, err),
		)
		return
	}

	state := e.def.StateFromAPI(ctx, api, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// ListDefinition is what a plural data source implements.
//
// Unlike the singular case there is no id: the config carries filters, the
// engine hands the whole config to the definition and takes back the model to
// write. Listing endpoints differ enough between families — different filters,
// different pagination, rows that are a summary rather than the full object —
// that the engine only owns the wiring.
type ListDefinition[Model any] interface {
	Meta() Meta
	Schema(ctx context.Context) schema.Schema
	List(ctx context.Context, c *client.Client, config Model, diags *diag.Diagnostics) Model
}

// NewListDataSource turns a ListDefinition into the constructor the provider
// registers.
func NewListDataSource[Model any](def ListDefinition[Model]) func() datasource.DataSource {
	return func() datasource.DataSource {
		return &listEngine[Model]{def: def}
	}
}

type listEngine[Model any] struct {
	def  ListDefinition[Model]
	http *client.Client
}

var (
	_ datasource.DataSource              = (*listEngine[any])(nil)
	_ datasource.DataSourceWithConfigure = (*listEngine[any])(nil)
)

func (e *listEngine[M]) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + e.def.Meta().Name
}

func (e *listEngine[M]) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = e.def.Schema(ctx)
}

func (e *listEngine[M]) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected *client.Client, got: %T. This is a provider bug.", req.ProviderData),
		)
		return
	}
	e.http = c
}

func (e *listEngine[M]) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config M
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	state := e.def.List(ctx, e.http, config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

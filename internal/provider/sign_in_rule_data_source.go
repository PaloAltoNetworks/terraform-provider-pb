// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_sign_in_rule"
)

var (
	_ datasource.DataSource              = &signInRuleDataSource{}
	_ datasource.DataSourceWithConfigure = &signInRuleDataSource{}
)

func NewSignInRuleDataSource() datasource.DataSource {
	return &signInRuleDataSource{}
}

type signInRuleDataSource struct {
	client signInRuleClient
}

func (d *signInRuleDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sign_in_rule"
}

func (d *signInRuleDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = gen.SignInRuleDataSourceSchema(ctx)
}

func (d *signInRuleDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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
	d.client = signInRuleClient{http: c}
}

// Read fetches one rule by id. scope and section come from the conversions the
// resource uses, wrapped in this package's types.
//
// positioning has no counterpart here: it is a write-only placement directive the
// API never returns, so the generated data source schema has no such attribute.
func (d *signInRuleDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config gen.SignInRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := config.Id.ValueString()
	api, err := d.client.GetSignInRule(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError(
			"Sign-In Rule not found",
			fmt.Sprintf("no sign-in rule with id %q", id),
		)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Sign-In Rule",
			fmt.Sprintf("reading Sign-In Rule (%s): %s", id, err),
		)
		return
	}

	scopeTypes := gen.ScopeValue{}.AttributeTypes(ctx)
	scope, d1 := gen.NewScopeValue(scopeTypes, scopeFromAPI(api.Scope, scopeTypes, &resp.Diagnostics).Attributes())
	resp.Diagnostics.Append(d1...)

	sectionTypes := gen.SectionValue{}.AttributeTypes(ctx)
	section := gen.NewSectionValueNull()
	if plain := sectionFromAPI(api.Section, sectionTypes, &resp.Diagnostics); !plain.IsNull() {
		v, d2 := gen.NewSectionValue(sectionTypes, plain.Attributes())
		resp.Diagnostics.Append(d2...)
		section = v
	}
	if resp.Diagnostics.HasError() {
		return
	}

	state := gen.SignInRuleModel{
		Id:       types.StringValue(api.Id),
		Name:     types.StringValue(api.Name),
		Mode:     types.StringValue(api.Mode),
		Action:   types.StringValue(api.Action),
		Priority: types.Int64Value(api.Priority),
		Scope:    scope,
		Section:  section,
	}
	// The API returns an unset description as "" rather than omitting it.
	if api.Description != nil && *api.Description != "" {
		state.Description = types.StringValue(*api.Description)
	} else {
		state.Description = types.StringNull()
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

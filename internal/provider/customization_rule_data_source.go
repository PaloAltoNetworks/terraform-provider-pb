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
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_customization_rule"
)

var (
	_ datasource.DataSource              = &customizationRuleDataSource{}
	_ datasource.DataSourceWithConfigure = &customizationRuleDataSource{}
)

func NewCustomizationRuleDataSource() datasource.DataSource {
	return &customizationRuleDataSource{}
}

type customizationRuleDataSource struct {
	client customizationRuleClient
}

func (d *customizationRuleDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_customization_rule"
}

func (d *customizationRuleDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = gen.CustomizationRuleDataSourceSchema(ctx)
}

func (d *customizationRuleDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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
	d.client = customizationRuleClient{http: c}
}

// Read fetches one rule by id. scope and section come from the conversions the
// resource uses, wrapped in this package's types.
//
// controls come from the same conversion the resource uses. Passing nil as the
// "sent" side is correct here: a data source has no request to fall back to, so
// whatever the API omits is genuinely absent rather than merely unechoed.
//
// positioning has no counterpart: it is a write-only placement directive the API
// never returns, so the generated data source schema has no such attribute.
func (d *customizationRuleDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config gen.CustomizationRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := config.Id.ValueString()
	api, err := d.client.GetCustomizationRule(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError(
			"Customization Rule not found",
			fmt.Sprintf("no customization rule with id %q", id),
		)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Customization Rule",
			fmt.Sprintf("reading Customization Rule (%s): %s", id, err),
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

	controlsTypes := gen.ControlsValue{}.AttributeTypes(ctx)
	controlsObj := customizationControlsToState(ctx, nil, api.Controls, controlsTypes, &resp.Diagnostics)
	controls := gen.NewControlsValueNull()
	if !controlsObj.IsNull() {
		v, dc := gen.NewControlsValue(controlsTypes, controlsObj.Attributes())
		resp.Diagnostics.Append(dc...)
		controls = v
	}

	profileTypes := gen.PolicyProfileValue{}.AttributeTypes(ctx)
	policyProfile := gen.NewPolicyProfileValueNull()
	if plain := sectionFromAPI(api.PolicyProfile, profileTypes, &resp.Diagnostics); !plain.IsNull() {
		v, dp := gen.NewPolicyProfileValue(profileTypes, plain.Attributes())
		resp.Diagnostics.Append(dp...)
		policyProfile = v
	}
	if resp.Diagnostics.HasError() {
		return
	}

	state := gen.CustomizationRuleModel{
		Id:            types.StringValue(api.Id),
		Name:          types.StringValue(api.Name),
		Mode:          types.StringValue(api.Mode),
		Priority:      types.Int64Value(api.Priority),
		Scope:         scope,
		Section:       section,
		Controls:      controls,
		PolicyProfile: policyProfile,
	}
	// The API returns an unset description as "" rather than omitting it.
	if api.Description != nil && *api.Description != "" {
		state.Description = types.StringValue(*api.Description)
	} else {
		state.Description = types.StringNull()
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

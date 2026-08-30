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
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_access_and_data_rule"
)

var (
	_ datasource.DataSource              = &accessAndDataRuleDataSource{}
	_ datasource.DataSourceWithConfigure = &accessAndDataRuleDataSource{}
)

func NewAccessAndDataRuleDataSource() datasource.DataSource {
	return &accessAndDataRuleDataSource{}
}

type accessAndDataRuleDataSource struct {
	client accessDataRuleClient
}

func (d *accessAndDataRuleDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_and_data_rule"
}

func (d *accessAndDataRuleDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = gen.AccessAndDataRuleDataSourceSchema(ctx)
}

func (d *accessAndDataRuleDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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
	d.client = accessDataRuleClient{http: c}
}

// Read fetches one rule by id. All five trees come from the conversions the
// resource uses, wrapped in this package's types.
//
// Passing nil as the "sent" side is correct here: a data source has no request to
// fall back to, so whatever the API omits is genuinely absent rather than merely
// unechoed. The one place that shows is saas.specific.urls, where the response
// carries bare strings and strict_mode is therefore null.
//
// positioning has no counterpart: it is a write-only placement directive the API
// never returns, so the generated data source schema has no such attribute.
func (d *accessAndDataRuleDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := config.Id.ValueString()
	api, err := d.client.GetAccessAndDataRule(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError(
			"Access and Data Rule not found",
			fmt.Sprintf("no access-and-data rule with id %q", id),
		)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Access and Data Rule",
			fmt.Sprintf("reading Access and Data Rule (%s): %s", id, err),
		)
		return
	}

	scopeTypes := gen.ScopeValue{}.AttributeTypes(ctx)
	scope, ds := gen.NewScopeValue(scopeTypes, scopeFromAPI(api.Scope, scopeTypes, &resp.Diagnostics).Attributes())
	resp.Diagnostics.Append(ds...)

	sectionTypes := gen.SectionValue{}.AttributeTypes(ctx)
	section := gen.NewSectionValueNull()
	if plain := sectionFromAPI(api.Section, sectionTypes, &resp.Diagnostics); !plain.IsNull() {
		v, dd := gen.NewSectionValue(sectionTypes, plain.Attributes())
		resp.Diagnostics.Append(dd...)
		section = v
	}

	controlSetTypes := gen.ControlSetValue{}.AttributeTypes(ctx)
	controlSet := gen.NewControlSetValueNull()
	if plain := sectionFromAPI(api.ControlSet, controlSetTypes, &resp.Diagnostics); !plain.IsNull() {
		v, dd := gen.NewControlSetValue(controlSetTypes, plain.Attributes())
		resp.Diagnostics.Append(dd...)
		controlSet = v
	}
	if resp.Diagnostics.HasError() {
		return
	}

	accessTypes := gen.AccessValue{}.AttributeTypes(ctx)
	access, da := gen.NewAccessValue(accessTypes,
		accessDataAccessToState(nil, api.Access, accessTypes, &resp.Diagnostics).Attributes())
	resp.Diagnostics.Append(da...)

	appsTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	applications, dap := gen.NewApplicationsValue(appsTypes,
		accessDataApplicationsToState(ctx, nil, api.Applications, appsTypes, &resp.Diagnostics).Attributes())
	resp.Diagnostics.Append(dap...)

	trackingTypes := gen.TrackingValue{}.AttributeTypes(ctx)
	tracking, dt := gen.NewTrackingValue(trackingTypes,
		accessDataTrackingToState(nil, api.Tracking, trackingTypes, &resp.Diagnostics).Attributes())
	resp.Diagnostics.Append(dt...)

	dataControlsTypes := gen.DataControlsValue{}.AttributeTypes(ctx)
	dataControls := gen.NewDataControlsValueNull()
	if api.DataControls != nil {
		v, dd := gen.NewDataControlsValue(dataControlsTypes,
			accessDataDataControlsToState(ctx, nil, api.DataControls, dataControlsTypes, &resp.Diagnostics).Attributes())
		resp.Diagnostics.Append(dd...)
		dataControls = v
	}

	loginControlsTypes := gen.LoginControlsValue{}.AttributeTypes(ctx)
	loginControls := gen.NewLoginControlsValueNull()
	if api.LoginControls != nil {
		v, dd := gen.NewLoginControlsValue(loginControlsTypes,
			accessDataLoginControlsToState(nil, api.LoginControls, loginControlsTypes, &resp.Diagnostics).Attributes())
		resp.Diagnostics.Append(dd...)
		loginControls = v
	}
	if resp.Diagnostics.HasError() {
		return
	}

	state := gen.AccessAndDataRuleModel{
		Id:            types.StringValue(api.Id),
		Name:          types.StringValue(api.Name),
		Mode:          types.StringValue(api.Mode),
		Priority:      types.Int64Value(api.Priority),
		Scope:         scope,
		Section:       section,
		ControlSet:    controlSet,
		Access:        access,
		Applications:  applications,
		Tracking:      tracking,
		DataControls:  dataControls,
		LoginControls: loginControls,
	}
	// The API returns an unset description as "" rather than omitting it.
	if api.Description != nil && *api.Description != "" {
		state.Description = types.StringValue(*api.Description)
	} else {
		state.Description = types.StringNull()
	}
	if api.AuthenticationState != nil && *api.AuthenticationState != "" {
		state.AuthenticationState = types.StringValue(*api.AuthenticationState)
	} else {
		state.AuthenticationState = types.StringNull()
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

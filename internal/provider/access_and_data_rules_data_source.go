// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_access_and_data_rules"
)

// See security_rules_data_source.go for why the four are separate and for
// the shared row mapping.

var (
	_ datasource.DataSource              = &accessAndDataRulesDataSource{}
	_ datasource.DataSourceWithConfigure = &accessAndDataRulesDataSource{}
)

func NewAccessAndDataRulesDataSource() datasource.DataSource {
	return &accessAndDataRulesDataSource{}
}

type accessAndDataRulesDataSource struct {
	client policyRulesClient
}

func (d *accessAndDataRulesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_and_data_rules"
}

func (d *accessAndDataRulesDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = gen.AccessAndDataRulesDataSourceSchema(ctx)
}

func (d *accessAndDataRulesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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
	d.client = policyRulesClient{http: c, base: accessAndDataPolicyPath}
}

func (d *accessAndDataRulesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config gen.AccessAndDataRulesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	filters := policyRuleFilters{
		Name:                    config.Name.ValueString(),
		Ids:                     stringsFromList(ctx, config.Id, &resp.Diagnostics),
		Modes:                   stringsFromList(ctx, config.Mode, &resp.Diagnostics),
		Users:                   stringsFromList(ctx, config.User, &resp.Diagnostics),
		UserEmails:              stringsFromList(ctx, config.UserEmail, &resp.Diagnostics),
		UserGroups:              stringsFromList(ctx, config.UserGroup, &resp.Diagnostics),
		DeviceGroups:            stringsFromList(ctx, config.DeviceGroup, &resp.Diagnostics),
		UserExplicitOnly:        boolPointer(config.UserExplicitOnly),
		DeviceGroupExplicitOnly: boolPointer(config.DeviceGroupExplicitOnly),
		IncludeTotalCount:       boolPointer(config.IncludeTotalCount),
	}
	if resp.Diagnostics.HasError() {
		return
	}

	query := filters.query()
	// access-and-data carries a longer filter set than the other families.
	addListParam(ctx, query, "application", config.Application, &resp.Diagnostics)
	addListParam(ctx, query, "applicationGroup", config.ApplicationGroup, &resp.Diagnostics)
	addListParam(ctx, query, "logLevel", config.LogLevel, &resp.Diagnostics)
	addListParam(ctx, query, "dlpProfileId", config.DlpProfileId, &resp.Diagnostics)
	addListParam(ctx, query, "dataControl", config.DataControl, &resp.Diagnostics)
	addListParam(ctx, query, "loginControl", config.LoginControl, &resp.Diagnostics)
	addListParam(ctx, query, "webClassification", config.WebClassification, &resp.Diagnostics)
	addListParam(ctx, query, "webAccess", config.WebAccess, &resp.Diagnostics)
	addBoolParam(query, "applicationExplicitOnly", config.ApplicationExplicitOnly)
	addBoolParam(query, "anySaasApplication", config.AnySaasApplication)
	addBoolParam(query, "anyPrivateApplication", config.AnyPrivateApplication)
	addBoolParam(query, "anyRemoteApplication", config.AnyRemoteApplication)
	addBoolParam(query, "anyLocalDesktopApplication", config.AnyLocalDesktopApplication)
	addBoolParam(query, "hasDlpProfile", config.HasDlpProfile)
	if resp.Diagnostics.HasError() {
		return
	}

	rules, hasNextPage, cursor, err := d.client.ListRules(ctx, query)
	if err != nil {
		resp.Diagnostics.AddError("Error listing Access and Data Rules", err.Error())
		return
	}

	attrTypes := gen.DataValue{}.AttributeTypes(ctx)
	elems := make([]attr.Value, 0, len(rules))
	for _, r := range rules {
		cv, cd := gen.NewDataValue(attrTypes, policyRuleRow(r, childTypes(attrTypes, "section"), &resp.Diagnostics))
		resp.Diagnostics.Append(cd...)
		elems = append(elems, cv)
	}
	list, d2 := types.ListValue(gen.DataValue{}.Type(ctx), elems)
	resp.Diagnostics.Append(d2...)

	pageInfo, d3 := gen.NewPageInfoValue(gen.PageInfoValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"cursor":        types.StringValue(cursor),
		"has_next_page": types.BoolValue(hasNextPage),
	})
	resp.Diagnostics.Append(d3...)
	if resp.Diagnostics.HasError() {
		return
	}

	config.Data = list
	config.PageInfo = pageInfo
	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}

// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_security_rules"
)

// The four rule data sources are one implementation four times over, differing
// only in type name, policy path and generated package — the same arrangement as
// the section resources, and for the same reason: each family gets its own
// generated package, so a value built for one cannot be placed in another.
//
// Each lists the rules of a policy. The endpoint returns rules and sections
// interleaved; the section entries are dropped, so `position` (which counts
// both) has gaps while `evaluation_order` (rules only) does not.

var (
	_ datasource.DataSource              = &securityRulesDataSource{}
	_ datasource.DataSourceWithConfigure = &securityRulesDataSource{}
)

func NewSecurityRulesDataSource() datasource.DataSource {
	return &securityRulesDataSource{}
}

type securityRulesDataSource struct {
	client policyRulesClient
}

func (d *securityRulesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_security_rules"
}

func (d *securityRulesDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = gen.SecurityRulesDataSourceSchema(ctx)
}

func (d *securityRulesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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
	d.client = policyRulesClient{http: c, base: securityPolicyPath}
}

func (d *securityRulesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config gen.SecurityRulesModel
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
	addListParam(ctx, query, "control", config.Control, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	rules, hasNextPage, cursor, err := d.client.ListRules(ctx, query)
	if err != nil {
		resp.Diagnostics.AddError("Error listing Security Rules", err.Error())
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

// policyRuleRow maps one rule onto the attributes of a data element. The shape
// is the same in all four generated packages, so the caller supplies the types.
func policyRuleRow(r policyItem, sectionTypes map[string]attr.Type, diags *diag.Diagnostics) map[string]attr.Value {
	section := types.ObjectNull(sectionTypes)
	if r.Section != nil {
		v, d := types.ObjectValue(sectionTypes, map[string]attr.Value{
			"id":   types.StringValue(r.Section.Id),
			"name": types.StringValue(r.Section.Name),
		})
		diags.Append(d...)
		section = v
	}
	return map[string]attr.Value{
		"id":               types.StringValue(r.Id),
		"name":             types.StringValue(r.Name),
		"type_":            types.StringValue(r.Type),
		"mode":             types.StringPointerValue(r.Mode),
		"description":      types.StringPointerValue(r.Description),
		"position":         types.Int64PointerValue(r.Position),
		"evaluation_order": types.Int64PointerValue(r.EvaluationOrder),
		"section":          section,
	}
}

// stringsFromList reads an optional list-of-strings filter. A null or unknown
// list means the filter was not set.
func stringsFromList(ctx context.Context, list types.List, diags *diag.Diagnostics) []string {
	if list.IsNull() || list.IsUnknown() {
		return nil
	}
	var out []string
	diags.Append(list.ElementsAs(ctx, &out, false)...)
	return out
}

// boolPointer distinguishes "not set" from "set to false".
func boolPointer(v types.Bool) *bool {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	b := v.ValueBool()
	return &b
}

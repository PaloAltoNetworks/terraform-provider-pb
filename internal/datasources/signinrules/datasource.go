// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package signinrules implements pb_sign_in_rules, the plural data source.
//
// It is a package of its own rather than part of internal/resources/signinrule
// because it reads a different endpoint. GET /v1/policy/sign-in returns the whole
// ordered policy as paginated summary rows; GET /v1/policy/sign-in/rules/{id}
// returns one full rule. The two responses share a name and almost nothing else:
// a row carries position, evaluation_order and type_, and carries neither scope
// nor action.
//
// The consequence for a practitioner is worth stating in the docs: this data
// source lists and filters, and a configuration that needs a rule's scope or
// action reads pb_sign_in_rule by id.
package signinrules

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_sign_in_rules"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/resources/policy"
)

// NewDataSource is what the provider registry references.
func NewDataSource() datasource.DataSource {
	return core.NewListDataSource[gen.SignInRulesModel](definition{})()
}

type definition struct{}

var _ core.ListDefinition[gen.SignInRulesModel] = definition{}

func (definition) Meta() core.Meta {
	return core.Meta{Name: "sign_in_rules", Label: "Sign-In Rules"}
}

func (definition) Schema(ctx context.Context) dsschema.Schema {
	return gen.SignInRulesDataSourceSchema(ctx)
}

// List queries the policy listing endpoint and maps the rows.
//
// Filtering happens server-side rather than in HCL, which keeps a large policy
// cheap to query. Paging is walked inside policy.ListClient: returning only the
// first page would silently omit the rest, and HCL cannot ask for the next one.
func (definition) List(ctx context.Context, c *client.Client, config gen.SignInRulesModel, diags *diag.Diagnostics) gen.SignInRulesModel {
	filters := policy.Filters{
		Name:                    config.Name.ValueString(),
		Ids:                     core.StringsFrom(ctx, config.Id, diags),
		Modes:                   core.StringsFrom(ctx, config.Mode, diags),
		Users:                   core.StringsFrom(ctx, config.User, diags),
		UserEmails:              core.StringsFrom(ctx, config.UserEmail, diags),
		UserGroups:              core.StringsFrom(ctx, config.UserGroup, diags),
		DeviceGroups:            core.StringsFrom(ctx, config.DeviceGroup, diags),
		UserExplicitOnly:        core.OptionalBool(config.UserExplicitOnly),
		DeviceGroupExplicitOnly: core.OptionalBool(config.DeviceGroupExplicitOnly),
		IncludeTotalCount:       core.OptionalBool(config.IncludeTotalCount),
	}
	if diags.HasError() {
		return config
	}

	query := filters.Query()
	// action is this family's own filter; the shared set does not carry it.
	policy.AddListParam(ctx, query, "action", config.Action, diags)
	if diags.HasError() {
		return config
	}

	rules, page, err := policy.ListClient{HTTP: c, Base: policy.SignInPath}.ListRules(ctx, query)
	if err != nil {
		diags.AddError("Error listing Sign-In Rules", err.Error())
		return config
	}

	rowTypes := gen.DataValue{}.AttributeTypes(ctx)
	rows := make([]attr.Value, 0, len(rules))
	for _, r := range rules {
		row, d := gen.NewDataValue(rowTypes, policy.RowToState(r, rowTypes, diags))
		diags.Append(d...)
		rows = append(rows, row)
	}
	list, d := types.ListValue(gen.DataValue{}.Type(ctx), rows)
	diags.Append(d...)

	pageInfo, d := gen.NewPageInfoValue(gen.PageInfoValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"cursor":        types.StringValue(page.Cursor),
		"has_next_page": types.BoolValue(page.HasNextPage),
	})
	diags.Append(d...)
	if diags.HasError() {
		return config
	}

	config.Data = list
	config.PageInfo = pageInfo
	return config
}

// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_sign_in_rule"
	listgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_sign_in_rules"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/resources/policy"
)

// NewDataSource is the singular data source: one rule, by id.
func NewDataSource() datasource.DataSource {
	return core.NewItemDataSource[dsgen.SignInRuleModel](itemDefinition{})()
}

type itemDefinition struct{}

var _ core.ItemDefinition[dsgen.SignInRuleModel, Response] = itemDefinition{}

func (itemDefinition) Meta() core.Meta {
	return core.Meta{Name: "sign_in_rule", Label: "Sign-In Rule"}
}

func (itemDefinition) Schema(ctx context.Context) dsschema.Schema {
	// No overrides: a data source has no plan, so the Optional+Computed
	// distinction that the resource schema has to correct does not arise.
	return dsgen.SignInRuleDataSourceSchema(ctx)
}

func (itemDefinition) API(c *client.Client) core.Reader[Response] {
	return API{http: c}
}

func (itemDefinition) ID(m dsgen.SignInRuleModel) string {
	return m.Id.ValueString()
}

func (itemDefinition) StateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) dsgen.SignInRuleModel {
	return DataSourceStateFromAPI(ctx, api, diags)
}

// NewListDataSource is the plural data source: the whole sign-in policy,
// filtered server-side.
func NewListDataSource() datasource.DataSource {
	return core.NewListDataSource[listgen.SignInRulesModel](listDefinition{})()
}

type listDefinition struct{}

var _ core.ListDefinition[listgen.SignInRulesModel] = listDefinition{}

func (listDefinition) Meta() core.Meta {
	return core.Meta{Name: "sign_in_rules", Label: "Sign-In Rules"}
}

func (listDefinition) Schema(ctx context.Context) dsschema.Schema {
	return listgen.SignInRulesDataSourceSchema(ctx)
}

// List queries the listing endpoint and maps the rows.
//
// The rows are a summary, not the full rule: the listing endpoint returns what
// is common to rules and sections, so there is no scope and no action here. A
// configuration needing those reads the singular data source by id.
func (listDefinition) List(ctx context.Context, c *client.Client, config listgen.SignInRulesModel, diags *diag.Diagnostics) listgen.SignInRulesModel {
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

	rowTypes := listgen.DataValue{}.AttributeTypes(ctx)
	rows := make([]attr.Value, 0, len(rules))
	for _, r := range rules {
		row, d := listgen.NewDataValue(rowTypes, policy.RowToState(r, rowTypes, diags))
		diags.Append(d...)
		rows = append(rows, row)
	}
	list, d := types.ListValue(listgen.DataValue{}.Type(ctx), rows)
	diags.Append(d...)

	pageInfo, d := listgen.NewPageInfoValue(listgen.PageInfoValue{}.AttributeTypes(ctx), map[string]attr.Value{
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

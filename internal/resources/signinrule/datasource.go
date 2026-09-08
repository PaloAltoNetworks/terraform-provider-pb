// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_sign_in_rule"
)

// The singular data source lives here, with the resource, because it is the same
// endpoint: GET /v1/policy/sign-in/rules/{id} returns the same object the
// resource reads, so Response and the conversions are shared and only the
// generated model type differs.
//
// The plural data source does NOT live here. It reads a different endpoint
// (GET /v1/policy/sign-in, the whole ordered policy) which returns a different
// shape — paginated summary rows carrying position and evaluation_order, and
// carrying neither scope nor action. It is internal/datasources/signinrules.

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

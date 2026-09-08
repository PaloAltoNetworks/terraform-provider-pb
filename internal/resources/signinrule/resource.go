// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_rule"
)

// NewResource is what the provider registry references.
func NewResource() resource.Resource {
	return core.NewResource[gen.SignInRuleModel](definition{})()
}

// definition wires the pieces together. There is no logic here on purpose: CRUD
// lives in core/resource.go, conversion in body.go and state.go, transport in
// client.go. If something needs to happen only for this resource, it belongs in
// one of those, not here.
type definition struct{}

var _ core.Definition[gen.SignInRuleModel, Body, Response] = definition{}

func (definition) Meta() core.Meta {
	return core.Meta{Name: "sign_in_rule", Label: "Sign-In Rule"}
}

func (definition) Schema(ctx context.Context) schema.Schema {
	return Schema(ctx)
}

func (definition) API(c *client.Client) core.API[Body, Response] {
	return API{http: c}
}

func (definition) ID(m gen.SignInRuleModel) string {
	return m.Id.ValueString()
}

func (definition) BodyFromPlan(ctx context.Context, plan gen.SignInRuleModel, diags *diag.Diagnostics) Body {
	return BodyFromPlan(ctx, plan, diags)
}

func (definition) StateFromAPI(ctx context.Context, api Response, base gen.SignInRuleModel, diags *diag.Diagnostics) gen.SignInRuleModel {
	return StateFromAPI(ctx, api, base, diags)
}

// ImportIgnores lists what an import cannot recover.
//
// positioning is a write-only placement directive: the API accepts it and never
// returns it. A managed rule keeps it because StateFromAPI folds into the plan,
// but an import has no plan to fold into, so an imported rule has a null
// positioning while the configuration names one. What the import *does* recover
// is priority, which is the observable result of the positioning.
func (definition) ImportIgnores() []string {
	return []string{"positioning"}
}

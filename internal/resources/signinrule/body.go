// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/resources/policy"
)

// BodyFromPlan converts the planned rule into the request payload. It is the
// core.Definition method, declared here rather than forwarded from resource.go.
//
// The plan is read rather than the config because it carries schema defaults and
// plan-modifier results that the config does not. An attribute the practitioner
// did not configure is unknown in the plan; core.Optional* turns that into an
// omitted field rather than an explicit null.
func (definition) BodyFromPlan(ctx context.Context, plan gen.SignInRuleModel, diags *diag.Diagnostics) Body {
	body := Body{
		// Required by the schema, so these are always known.
		Name:        plan.Name.ValueString(),
		Mode:        plan.Mode.ValueString(),
		Action:      plan.Action.ValueString(),
		Description: core.OptionalString(plan.Description),
	}

	scope, d := plan.Scope.ToObjectValue(ctx)
	diags.Append(d...)
	if diags.HasError() {
		return body
	}
	body.Scope = policy.ScopeToBody(ctx, scope, diags)

	positioning, d := plan.Positioning.ToObjectValue(ctx)
	diags.Append(d...)
	if diags.HasError() {
		return body
	}
	body.Positioning = policy.PositioningToBody(ctx, positioning, diags)

	return body
}

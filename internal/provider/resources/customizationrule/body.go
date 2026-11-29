// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// BodyFromPlan converts a model into the request payload: the plan on create and update, the configuration for the plan-time dry run, the prior state for the refresh-time one.
// Reflection handles everything but scope, whose shared types carry no tfsdk tags.
func BodyFromPlan(ctx context.Context, plan gen.CustomizationRuleModel, diags *diag.Diagnostics) Body {
	body := Body{
		Name:        plan.Name.ValueString(),
		Mode:        plan.Mode.ValueString(),
		Description: core.OptionalString(plan.Description),
	}

	scope, d := plan.Scope.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return body
	}
	body.Scope = shared.ScopeToBody(ctx, scope, diags)

	body.Controls = controlsBody(ctx, plan.Controls, diags)

	return body
}

// A rule with no controls sends none, rather than an object of 39 nulls.
func controlsBody(ctx context.Context, plan gen.ControlsValue, diags *diag.Diagnostics) *Controls {
	if plan.IsNull() || plan.IsUnknown() {
		return nil
	}

	var body Controls
	decodePlanned(ctx, plan, &body, diags)
	return &body
}

// decodePlanned treats an unknown as "unconfigured", via UnhandledUnknownAsEmpty:
// nil on a pointer field, so the subtree is omitted rather than sent as null.
func decodePlanned(ctx context.Context, plan basetypes.ObjectValuable, body any, diags *diag.Diagnostics) {
	obj, d := plan.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return
	}

	diags.Append(obj.As(ctx, body, basetypes.ObjectAsOptions{UnhandledUnknownAsEmpty: true})...)
}

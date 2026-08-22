// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// securityRuleBody is the POST/PUT payload; both endpoints take the same shape.
// It carries json tags only — the plan is read into the generated model, which is
// framework types throughout, and converted here. Keeping the two apart is what
// lets the model hold unknown values that must not reach the request body.
type securityRuleBody struct {
	Name        string            `json:"name"`
	Mode        string            `json:"mode"`
	Description *string           `json:"description,omitempty"`
	Scope       *shared.ScopeBody `json:"scope,omitempty"`
	Controls    *controlsBody     `json:"controls"`
}

// bodyFromPlan converts the planned model into the request body payload.
//
// Reading the plan rather than the config is deliberate: the plan is what
// Terraform committed to, and it carries the schema defaults and plan-modifier
// results that the config does not. security_rule has 7 attributes with generated
// defaults; sourcing the payload from config would silently drop all of them.
//
// Nearly every attribute is Optional+Computed, so an unconfigured one is unknown
// in the plan. Each is checked and omitted rather than sent as a null.
func bodyFromPlan(ctx context.Context, plan gen.SecurityRuleModel, diags *diag.Diagnostics) securityRuleBody {
	body := securityRuleBody{
		Name: plan.Name.ValueString(),
		Mode: plan.Mode.ValueString(),
	}

	// The API rejects both a missing controls key and an empty one
	// (minProperties: 1); controls is Required in the schema, so a valid plan
	// always carries at least one.
	body.Controls = controlsToBody(ctx, plan.Controls, diags)

	if !plan.Description.IsNull() && !plan.Description.IsUnknown() {
		v := plan.Description.ValueString()
		body.Description = &v
	}

	scope, d := plan.Scope.ToObjectValue(ctx)
	diags.Append(d...)
	if !diags.HasError() {
		body.Scope = shared.ScopeToBody(ctx, scope, diags)
	}

	return body
}

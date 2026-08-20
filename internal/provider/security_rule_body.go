// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// securityRuleBody is the POST/PUT payload; both endpoints take the same shape.
// It carries json tags only — the plan is read into the generated model, which is
// framework types throughout, and converted here. Keeping the two apart is what
// lets the model hold unknown values that must not reach the wire.
type securityRuleBody struct {
	Name        string            `json:"name"`
	Mode        string            `json:"mode"`
	Description *string           `json:"description,omitempty"`
	Scope       *shared.ScopeBody `json:"scope,omitempty"`
	Controls    map[string]any    `json:"controls"`
}

// bodyFromPlan converts the planned model into the wire payload.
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
		// The API rejects a missing controls key and an empty one alike
		// (minProperties: 1), so this is always sent — never omitempty.
		Controls: map[string]any{},
	}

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

// validateControls fails loudly while the controls tree is untranslated, so a
// configured block is never silently omitted from the payload.
func validateControls(plan gen.SecurityRuleModel, diags *diag.Diagnostics) {
	if plan.Controls.IsNull() || plan.Controls.IsUnknown() {
		return
	}
	diags.AddAttributeError(
		path.Root("controls"),
		"Controls Not Yet Supported",
		"pb_security_rule cannot yet translate the controls block into an API "+
			"payload. See KNOWN_ISSUES.md.",
	)
}

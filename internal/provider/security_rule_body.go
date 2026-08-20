// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// securityRuleConfig is the decode target for req.Config.Get.
//
// Config rather than Plan is load bearing: nearly every attribute here is
// Optional+Computed, so one the practitioner did not configure is *unknown* in
// the plan, and an unknown cannot be decoded into a plain Go string or slice.
// Config has no unknowns — an unset attribute is null — so the plain types below
// decode cleanly. Nothing is lost: the schema defaults were generated from the
// spec's own `default:` keywords, so letting the API apply them is equivalent.
//
// Config.Get requires an exact struct<->object match, so every schema attribute
// appears here, including the server-owned ones that never reach the wire.
type securityRuleConfig struct {
	Name        string            `tfsdk:"name"`
	Mode        string            `tfsdk:"mode"`
	Description *string           `tfsdk:"description"`
	Scope       *shared.ScopeBody `tfsdk:"scope"`
	Controls    gen.ControlsValue `tfsdk:"controls"`

	Id            types.String           `tfsdk:"id"`
	PolicyProfile gen.PolicyProfileValue `tfsdk:"policy_profile"`
	Section       gen.SectionValue       `tfsdk:"section"`
}

// securityRuleBody is the POST/PUT payload; both endpoints take the same shape.
type securityRuleBody struct {
	Name        string            `json:"name"`
	Mode        string            `json:"mode"`
	Description *string           `json:"description,omitempty"`
	Scope       *shared.ScopeBody `json:"scope,omitempty"`
	Controls    map[string]any    `json:"controls"`
}

// toBody converts decoded configuration into the wire payload.
func (c securityRuleConfig) toBody() securityRuleBody {
	return securityRuleBody{
		Name:        c.Name,
		Mode:        c.Mode,
		Description: c.Description,
		Scope:       c.Scope,
		// The API rejects a missing controls key even when no control is set, so
		// this is always present — never omitempty.
		// TODO(controls): translate c.Controls field by field; until then
		// validateControls rejects a configured block rather than dropping it.
		Controls: map[string]any{},
	}
}

// validateControls fails loudly while the controls tree is untranslated, so a
// configured block is never silently omitted from the payload.
func validateControls(c securityRuleConfig, diags *diag.Diagnostics) {
	if c.Controls.IsNull() || c.Controls.IsUnknown() {
		return
	}
	diags.AddAttributeError(
		path.Root("controls"),
		"Controls Not Yet Supported",
		"pb_security_rule cannot yet translate the controls block into an API "+
			"payload. Remove it from the configuration until support lands.",
	)
}

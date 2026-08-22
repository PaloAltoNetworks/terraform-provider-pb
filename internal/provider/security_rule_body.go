// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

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
	Positioning *positioningBody  `json:"positioning,omitempty"`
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

	body.Positioning = positioningToBody(ctx, plan.Positioning, diags)

	scope, d := plan.Scope.ToObjectValue(ctx)
	diags.Append(d...)
	if !diags.HasError() {
		body.Scope = shared.ScopeToBody(ctx, scope, diags)
	}

	return body
}

// positioning places a rule relative to another rule or section. It is a POST/PUT
// input only — the GET never returns it — so it is write-only in practice.
type positioningPlan struct {
	Target basetypes.ObjectValue `tfsdk:"target"`
}

type targetPlan struct {
	Anchor    basetypes.ObjectValue `tfsdk:"anchor"`
	Position  types.String          `tfsdk:"position"`
	SectionId types.String          `tfsdk:"section_id"`
}

type anchorPlan struct {
	Id    types.String `tfsdk:"id"`
	Type_ types.String `tfsdk:"type_"`
}

type positioningBody struct {
	Target targetBody `json:"target"`
}

type targetBody struct {
	Anchor    *anchorBody `json:"anchor,omitempty"`
	Position  string      `json:"position"`
	SectionId *string     `json:"sectionId,omitempty"`
}

type anchorBody struct {
	Id   string `json:"id"`
	Type string `json:"type"`
}

// positioningToBody converts the planned placement directive into the payload.
func positioningToBody(ctx context.Context, v gen.PositioningValue, diags *diag.Diagnostics) *positioningBody {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	obj, d := v.ToObjectValue(ctx)
	diags.Append(d...)
	if diags.HasError() {
		return nil
	}

	var p positioningPlan
	diags.Append(obj.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	if p.Target.IsNull() || p.Target.IsUnknown() {
		return nil
	}

	var t targetPlan
	diags.Append(p.Target.As(ctx, &t, basetypes.ObjectAsOptions{})...)
	body := &positioningBody{Target: targetBody{Position: t.Position.ValueString()}}

	if !t.SectionId.IsNull() && !t.SectionId.IsUnknown() {
		s := t.SectionId.ValueString()
		body.Target.SectionId = &s
	}
	if !t.Anchor.IsNull() && !t.Anchor.IsUnknown() {
		var a anchorPlan
		diags.Append(t.Anchor.As(ctx, &a, basetypes.ObjectAsOptions{})...)
		body.Target.Anchor = &anchorBody{Id: a.Id.ValueString(), Type: a.Type_.ValueString()}
	}
	return body
}

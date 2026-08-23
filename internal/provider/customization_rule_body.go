// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// customizationRuleBody is the POST/PUT payload; both endpoints take the same
// shape. The controls tree lives in customization_rule_controls*.go.
type customizationRuleBody struct {
	Name        string                        `json:"name"`
	Mode        string                        `json:"mode"`
	Description *string                       `json:"description,omitempty"`
	Scope       *shared.ScopeBody             `json:"scope,omitempty"`
	Positioning *customizationPositioningBody `json:"positioning,omitempty"`
	Controls    *customizationControlsBody    `json:"controls"`
}

// positioning places a rule relative to another rule or section. It is a
// POST/PUT input only — the GET never returns it.
type customizationPositioningPlan struct {
	Target basetypes.ObjectValue `tfsdk:"target"`
}

type customizationTargetPlan struct {
	Anchor    basetypes.ObjectValue `tfsdk:"anchor"`
	Position  types.String          `tfsdk:"position"`
	SectionId types.String          `tfsdk:"section_id"`
}

type customizationAnchorPlan struct {
	Id    types.String `tfsdk:"id"`
	Type_ types.String `tfsdk:"type_"`
}

type customizationPositioningBody struct {
	Target customizationTargetBody `json:"target"`
}

type customizationTargetBody struct {
	Anchor    *customizationAnchorBody `json:"anchor,omitempty"`
	Position  string                   `json:"position"`
	SectionId *string                  `json:"sectionId,omitempty"`
}

type customizationAnchorBody struct {
	Id   string `json:"id"`
	Type string `json:"type"`
}

// customizationRuleBodyFromPlan converts the planned model into the payload.
//
// The plan is read rather than the config because it carries schema defaults and
// plan-modifier results the config does not. Attributes the practitioner did not
// configure are unknown in the plan and are omitted rather than sent as null.
func customizationRuleBodyFromPlan(ctx context.Context, plan gen.CustomizationRuleModel, diags *diag.Diagnostics) customizationRuleBody {
	body := customizationRuleBody{
		Name: plan.Name.ValueString(),
		Mode: plan.Mode.ValueString(),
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

	body.Positioning = customizationPositioningToBody(ctx, plan.Positioning, diags)

	// The API rejects both a missing controls key and an empty one
	// (minProperties: 1); controls is Required in the schema, so a valid plan
	// always carries at least one.
	body.Controls = customizationControlsToBody(ctx, plan.Controls, diags)

	return body
}

func customizationPositioningToBody(ctx context.Context, v gen.PositioningValue, diags *diag.Diagnostics) *customizationPositioningBody {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	obj, d := v.ToObjectValue(ctx)
	diags.Append(d...)
	if diags.HasError() {
		return nil
	}

	var p customizationPositioningPlan
	diags.Append(obj.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	if p.Target.IsNull() || p.Target.IsUnknown() {
		return nil
	}

	var t customizationTargetPlan
	diags.Append(p.Target.As(ctx, &t, basetypes.ObjectAsOptions{})...)
	body := &customizationPositioningBody{
		Target: customizationTargetBody{Position: t.Position.ValueString()},
	}

	if !t.SectionId.IsNull() && !t.SectionId.IsUnknown() {
		v := t.SectionId.ValueString()
		body.Target.SectionId = &v
	}
	if !t.Anchor.IsNull() && !t.Anchor.IsUnknown() {
		var a customizationAnchorPlan
		diags.Append(t.Anchor.As(ctx, &a, basetypes.ObjectAsOptions{})...)
		body.Target.Anchor = &customizationAnchorBody{
			Id:   a.Id.ValueString(),
			Type: a.Type_.ValueString(),
		}
	}
	return body
}

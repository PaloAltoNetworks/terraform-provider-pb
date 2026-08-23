// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// signInRuleBody is the POST/PUT payload; both endpoints take the same shape.
// Unlike security_rule there is no controls tree, and action is required.
type signInRuleBody struct {
	Name        string                 `json:"name"`
	Mode        string                 `json:"mode"`
	Action      string                 `json:"action"`
	Description *string                `json:"description,omitempty"`
	Scope       *shared.ScopeBody      `json:"scope,omitempty"`
	Positioning *signInPositioningBody `json:"positioning,omitempty"`
}

// positioning places a rule relative to another rule or section. It is a
// POST/PUT input only — the GET never returns it.
type signInPositioningPlan struct {
	Target basetypes.ObjectValue `tfsdk:"target"`
}

type signInTargetPlan struct {
	Anchor    basetypes.ObjectValue `tfsdk:"anchor"`
	Position  types.String          `tfsdk:"position"`
	SectionId types.String          `tfsdk:"section_id"`
}

type signInAnchorPlan struct {
	Id    types.String `tfsdk:"id"`
	Type_ types.String `tfsdk:"type_"`
}

type signInPositioningBody struct {
	Target signInTargetBody `json:"target"`
}

type signInTargetBody struct {
	Anchor    *signInAnchorBody `json:"anchor,omitempty"`
	Position  string            `json:"position"`
	SectionId *string           `json:"sectionId,omitempty"`
}

type signInAnchorBody struct {
	Id   string `json:"id"`
	Type string `json:"type"`
}

// signInRuleBodyFromPlan converts the planned model into the request payload.
//
// The plan is read rather than the config because it carries schema defaults and
// plan-modifier results that the config does not. Attributes the practitioner did
// not configure are unknown in the plan and are omitted rather than sent as null.
func signInRuleBodyFromPlan(ctx context.Context, plan gen.SignInRuleModel, diags *diag.Diagnostics) signInRuleBody {
	body := signInRuleBody{
		Name:   plan.Name.ValueString(),
		Mode:   plan.Mode.ValueString(),
		Action: plan.Action.ValueString(),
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

	body.Positioning = signInPositioningToBody(ctx, plan.Positioning, diags)
	return body
}

func signInPositioningToBody(ctx context.Context, v gen.PositioningValue, diags *diag.Diagnostics) *signInPositioningBody {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	obj, d := v.ToObjectValue(ctx)
	diags.Append(d...)
	if diags.HasError() {
		return nil
	}

	var p signInPositioningPlan
	diags.Append(obj.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	if p.Target.IsNull() || p.Target.IsUnknown() {
		return nil
	}

	var t signInTargetPlan
	diags.Append(p.Target.As(ctx, &t, basetypes.ObjectAsOptions{})...)
	body := &signInPositioningBody{Target: signInTargetBody{Position: t.Position.ValueString()}}

	if !t.SectionId.IsNull() && !t.SectionId.IsUnknown() {
		v := t.SectionId.ValueString()
		body.Target.SectionId = &v
	}
	if !t.Anchor.IsNull() && !t.Anchor.IsUnknown() {
		var a signInAnchorPlan
		diags.Append(t.Anchor.As(ctx, &a, basetypes.ObjectAsOptions{})...)
		body.Target.Anchor = &signInAnchorBody{
			Id:   a.Id.ValueString(),
			Type: a.Type_.ValueString(),
		}
	}
	return body
}

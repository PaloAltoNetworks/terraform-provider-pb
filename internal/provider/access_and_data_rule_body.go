// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// accessDataRuleBody is the POST/PUT payload; both endpoints take the same shape.
// access, applications and tracking are required alongside name and mode; the
// nested trees live in access_and_data_rule_trees.go.
type accessDataRuleBody struct {
	Name                string                       `json:"name"`
	Mode                string                       `json:"mode"`
	Description         *string                      `json:"description,omitempty"`
	AuthenticationState *string                      `json:"authenticationState,omitempty"`
	Scope               *shared.ScopeBody            `json:"scope,omitempty"`
	Positioning         *accessDataPositioningBody   `json:"positioning,omitempty"`
	Access              *accessDataAccessBody        `json:"access"`
	Applications        *accessDataApplicationsBody  `json:"applications"`
	Tracking            *accessDataTrackingBody      `json:"tracking"`
	DataControls        *accessDataDataControlsBody  `json:"dataControls,omitempty"`
	LoginControls       *accessDataLoginControlsBody `json:"loginControls,omitempty"`
}

// positioning places a rule relative to another rule or section. It is a
// POST/PUT input only — the GET never returns it.
type accessDataPositioningPlan struct {
	Target basetypes.ObjectValue `tfsdk:"target"`
}

type accessDataTargetPlan struct {
	Anchor    basetypes.ObjectValue `tfsdk:"anchor"`
	Position  types.String          `tfsdk:"position"`
	SectionId types.String          `tfsdk:"section_id"`
}

type accessDataAnchorPlan struct {
	Id    types.String `tfsdk:"id"`
	Type_ types.String `tfsdk:"type_"`
}

type accessDataPositioningBody struct {
	Target accessDataTargetBody `json:"target"`
}

type accessDataTargetBody struct {
	Anchor    *accessDataAnchorBody `json:"anchor,omitempty"`
	Position  string                `json:"position"`
	SectionId *string               `json:"sectionId,omitempty"`
}

type accessDataAnchorBody struct {
	Id   string `json:"id"`
	Type string `json:"type"`
}

// accessAndDataRuleBodyFromPlan converts the planned model into the payload.
//
// The plan is read rather than the config because it carries schema defaults and
// plan-modifier results the config does not. Attributes the practitioner did not
// configure are unknown in the plan and are omitted rather than sent as null.
func accessAndDataRuleBodyFromPlan(ctx context.Context, plan gen.AccessAndDataRuleModel, diags *diag.Diagnostics) accessDataRuleBody {
	body := accessDataRuleBody{
		Name: plan.Name.ValueString(),
		Mode: plan.Mode.ValueString(),
	}

	if !plan.Description.IsNull() && !plan.Description.IsUnknown() {
		v := plan.Description.ValueString()
		body.Description = &v
	}
	if !plan.AuthenticationState.IsNull() && !plan.AuthenticationState.IsUnknown() {
		v := plan.AuthenticationState.ValueString()
		body.AuthenticationState = &v
	}

	scope, d := plan.Scope.ToObjectValue(ctx)
	diags.Append(d...)
	if !diags.HasError() {
		body.Scope = shared.ScopeToBody(ctx, scope, diags)
	}

	body.Positioning = accessDataPositioningToBody(ctx, plan.Positioning, diags)

	access, d := plan.Access.ToObjectValue(ctx)
	diags.Append(d...)
	body.Access = accessDataAccessToBody(ctx, access, diags)

	applications, d := plan.Applications.ToObjectValue(ctx)
	diags.Append(d...)
	body.Applications = accessDataApplicationsToBody(ctx, applications, diags)

	tracking, d := plan.Tracking.ToObjectValue(ctx)
	diags.Append(d...)
	body.Tracking = accessDataTrackingToBody(ctx, tracking, diags)

	dataControls, d := plan.DataControls.ToObjectValue(ctx)
	diags.Append(d...)
	body.DataControls = accessDataDataControlsToBody(ctx, dataControls, diags)

	loginControls, d := plan.LoginControls.ToObjectValue(ctx)
	diags.Append(d...)
	body.LoginControls = accessDataLoginControlsToBody(ctx, loginControls, diags)

	return body
}

func accessDataPositioningToBody(ctx context.Context, v gen.PositioningValue, diags *diag.Diagnostics) *accessDataPositioningBody {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	obj, d := v.ToObjectValue(ctx)
	diags.Append(d...)
	if diags.HasError() {
		return nil
	}

	var p accessDataPositioningPlan
	diags.Append(obj.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	if p.Target.IsNull() || p.Target.IsUnknown() {
		return nil
	}

	var t accessDataTargetPlan
	diags.Append(p.Target.As(ctx, &t, basetypes.ObjectAsOptions{})...)
	body := &accessDataPositioningBody{
		Target: accessDataTargetBody{Position: t.Position.ValueString()},
	}

	if !t.SectionId.IsNull() && !t.SectionId.IsUnknown() {
		v := t.SectionId.ValueString()
		body.Target.SectionId = &v
	}
	if !t.Anchor.IsNull() && !t.Anchor.IsUnknown() {
		var a accessDataAnchorPlan
		diags.Append(t.Anchor.As(ctx, &a, basetypes.ObjectAsOptions{})...)
		body.Target.Anchor = &accessDataAnchorBody{
			Id:   a.Id.ValueString(),
			Type: a.Type_.ValueString(),
		}
	}
	return body
}

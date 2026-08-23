// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// The customization controls tree: 48 controls in roughly 35 shapes, only 12 of
// which share one. Conventions follow security_rule_controls.go —
// <shape>Plan / <shape>Body, <shape>ToBody (plan -> payload) and <shape>ToState
// (payload + response -> state), with every field written out and API field names
// spelled in json tags.
//
// ToState takes what was sent as well as what came back, preferring the response
// and falling back to what was sent, because the API accepts fields it does not
// echo.
//
// WORK IN PROGRESS: the 12 action-only controls and the 20 flat ones are wired
// (see customization_rule_controls_flat.go). The 16 that nest further are
// rejected by customizationControlsToBody with an explicit error rather than
// being silently dropped; see KNOWN_ISSUES.md.

// ---------------------------------------------------------------- action only

type customizationActionPlan struct {
	Action types.String `tfsdk:"action"`
}

type customizationActionBody struct {
	Action string `json:"action"`
}

func customizationActionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationActionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationActionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &customizationActionBody{Action: p.Action.ValueString()}
}

func customizationActionToState(sent, got *customizationActionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action": types.StringValue(b.Action),
	})
	diags.Append(d...)
	return v
}
